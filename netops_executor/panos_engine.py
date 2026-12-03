"""Unattended PAN-OS upgrades through Panorama. Ambiguous writes are never replayed.

An HA pair is one unit of work: a job for either member upgrades both, one at a time.
"""

import json
import math
import os
import time
from datetime import datetime, timezone
from functools import partial

from .aws_elb import GONE, HEALTHY, Aws, AwsError, capacity, cross_zone, is_address, target
from .config import HTTPTarget, under
from .credentials import Vault
from .device import BigIP, Plateau
from .image_cache import cached_image
from .panos import (
    FUNCTIONAL,
    HA_ELECTION,
    RESTART,
    SUSPEND,
    Firewall,
    Panorama,
    PanosError,
    PanosUnavailable,
    download,
    install,
    repository_download,
    repository_upload,
)
from .panos_models import PanosUpgradeRequest, feature_release, version_key
from .ssh import SSH, DeviceError, digest
from .stepped import CancelRequested, StepRunner
from .store import Conflict

TRAFFIC_CATEGORIES = ("interfaces", "routes", "bgp_peers", "ipsec_tunnels", "sessions", "arp")
# Values that mean an object carries traffic; baseline objects in this state must recover.
RESTORED = {"interfaces": {"up"}, "bgp_peers": {"established"}, "ipsec_tunnels": {"active"}}


def compare(baseline, current, policy):
    """Return critical failures, reportable differences and metrics for two traffic snapshots."""
    critical, findings, metrics = [], [], {}
    skipped = set(baseline.get("gaps", []))
    for category in TRAFFIC_CATEGORIES:
        if category in skipped:
            continue
        if category in current.get("gaps", []):
            critical.append(category + " could not be collected after the upgrade")
            continue
        before, after = baseline[category], current[category]
        if category in RESTORED:
            up = RESTORED[category]
            lost = sorted(k for k, v in before.items() if v in up and after.get(k) not in up)
            changed = sorted(
                k for k in set(before) | set(after) if before.get(k) != after.get(k) and k not in lost
            )
            if lost:
                item = category + " not restored: " + ", ".join(lost[:20])
                if policy.restore_required:
                    critical.append(item)
                else:
                    findings.append({"category": category, "change": "not restored", "objects": lost[:100]})
            if changed:
                findings.append({"category": category, "change": "state changed", "objects": changed[:100]})
        elif category == "routes":
            removed, added = sorted(set(before) - set(after)), sorted(set(after) - set(before))
            percent = 100 * len(after) / len(before) if before else 100
            metrics["route_percent"] = round(percent, 1)
            if policy.min_route_percent is not None and percent < policy.min_route_percent:
                critical.append(
                    f"route count {len(after)} is below {policy.min_route_percent}% of {len(before)}"
                )
            if removed:
                findings.append({"category": "routes", "change": "removed", "objects": removed[:100]})
            if added:
                findings.append({"category": "routes", "change": "added", "objects": added[:100]})
        else:
            minimum = policy.min_session_percent if category == "sessions" else policy.min_arp_percent
            percent = 100 * after / before if before else 100
            metrics[category + "_percent"] = round(percent, 1)
            # Counts always move; they only fail an explicit threshold.
            if minimum is not None and percent < minimum:
                critical.append(f"{category} count {after} is below {minimum}% of {before}")
    return critical, findings, metrics


def functional(state):
    return state in ("active", "passive") or state.startswith("active-")


def staged(member):
    """True once a member may boot or run software that was not validated: an install or reboot."""
    return bool(
        member.get("reboot_requested_at")
        or member.get("install", {}).get("status") in ("started", "completed")
    )


def unsynchronized(states):
    """Running configuration is out of sync on a member that has HA config sync enabled."""
    return any(h["sync_enabled"] != "no" and h["running_sync"] != "synchronized" for h in states)


def carries(state):
    """Active/passive "active", or "active-primary"/"active-secondary" in active/active."""
    return state == "active" or state.startswith("active-")


def base_images(listing, version):
    """Base images of version's feature release: flagged Base, else the lowest one downloaded below it."""
    feature = feature_release(version)
    same = sorted((v for v in listing if feature_release(v) == feature), key=version_key)
    flagged = {v for v in same if listing[v].get("base")}
    if flagged:
        return flagged
    lower = [v for v in same if listing[v].get("downloaded") and version_key(v) < version_key(version)]
    return set(lower[:1])


def old_images(listing, running, needed, target):
    """Split downloaded versions into kept (with the reason) and old, oldest first.

    The running image stays so the firewall can go back to it. Base images stay for the running
    release (PAN-OS needs one to reinstall a release from another feature release) and for the
    target (needed to install it even when this job does not stage it).
    """
    running_bases, target_bases = base_images(listing, running), base_images(listing, target)
    kept, old = {}, []
    for version in sorted((v for v, e in listing.items() if e.get("downloaded")), key=version_key):
        if version == running or listing[version].get("current"):
            kept[version] = "running"
        elif version in needed:
            kept[version] = "staged by this job"
        elif version in running_bases:
            kept[version] = "base image of the running release"
        elif version in target_bases:
            kept[version] = "base image of the target release"
        else:
            old.append(version)
    return kept, old


def now():
    return datetime.now(timezone.utc).isoformat()


def key(item):
    return item["id"], item.get("port")


class PanosRunner(StepRunner):
    device_errors = (PanosError, AwsError)
    error = PanosError
    model = PanosUpgradeRequest

    def __init__(
        self,
        settings,
        store,
        job,
        worker,
        panorama=None,
        sleep=time.sleep,
        clock=time.monotonic,
        f5=None,
        aws=Aws,
    ):
        super().__init__(settings, store, job, worker, sleep, clock)
        self.panorama = panorama
        self.firewalls = {}
        self.direct_clients = {}
        self.f5_device = f5
        self.aws_factory = aws
        self.aws_clients = {}
        self.aws_keys = None
        self.aws_zones = {}

    def setup(self):
        # Inside run(): a removed Panorama target or credential fails this job, never the worker.
        self.request = self.model.model_validate(self.job["request"])
        self.open_panorama()

    def open_panorama(self):
        if self.panorama is None:
            if self.request.panorama not in self.settings.http_targets:
                raise PanosError("Panorama HTTP target is not configured: " + self.request.panorama)
            self.panorama = Panorama(
                self.settings,
                self.store,
                self.request.panorama,
                self.request.credential_profiles,
                self.guard,
                self.audit,
            )

    def fw(self, serial):
        if serial not in self.firewalls:
            self.firewalls[serial] = Firewall(self.panorama, serial)
        return self.firewalls[serial]

    @property
    def ha(self):
        return self.result["ha"]

    @property
    def members(self):
        return self.ha["members"]

    def member(self, serial):
        return self.result.setdefault("members", {}).setdefault(serial, {})

    def peer_of(self, serial):
        return next(s for s in self.members if s != serial)

    def version(self, serial):
        member = self.member(serial)
        return member.get("boot_verified", {}).get("version") or member["source"]["version"]

    def unsafe(self):
        # A staged image boots on the next restart; a suspended unit carries no traffic.
        members = self.result.get("members", {}).values()
        return (
            any(m.get("suspended") or staged(m) for m in members)
            or any(p["current"] != p["original"] for p in self.result.get("preemption", {}).values())
            or self.f5_drained()
            or self.aws_drained()
        )

    def reserve(self):
        self.phase = "discover_ha"
        serial = self.request.serial
        # A review continuation keeps its recorded pair: a suspended or rebooting unit may be
        # unreachable, and validation samples recheck HA state anyway.
        topology = self.result.get("ha")
        if topology is None:
            entry = self.panorama.device(serial)
            if entry is None:
                raise PanosError("firewall is not managed by this Panorama")
            if not entry["connected"]:
                raise PanosError("firewall is not connected to Panorama")
            ha = self.fw(serial).ha_state()
            peer = entry["ha_peer"] if ha["enabled"] else None
            if ha["enabled"] and not peer:
                raise PanosError("HA is enabled but Panorama does not report the peer serial")
            topology = {
                "enabled": ha["enabled"],
                "peer": peer,
                "mode": ha["mode"],
                "members": [serial, peer] if peer else [serial],
            }
        peer = topology["peer"]
        keys = [self.job["lock_key"], "panos:" + serial]
        if peer:
            keys += ["panos:" + peer, "panos-ha:" + ":".join(sorted((serial, peer)))]
        if self.request.drains_aws():
            if topology["enabled"]:
                raise PanosError("aws_drain applies to standalone firewalls")
            if "aws_drain" not in self.result:
                self.aws_discover()
            # Two firewalls of one target group never drain at once, whatever upgrade_at_a_time is.
            keys += sorted(
                {"aws-target-group:" + g["arn"] for g in self.result["aws_drain"]["target_groups"]}
            )
        if self.request.f5_drain:
            # The same keys F5 upgrade, SSH and HTTP jobs take, so none can overlap the drain.
            f5 = self.settings.device(self.request.f5_drain.device)
            keys += ["device:" + f5.id, "endpoint:" + f5.host] + (
                ["group:" + f5.lock_group] if f5.lock_group else []
            )
        if not self.store.reserve(self.job["id"], self.worker, keys):
            if self.result.get("mutations"):
                raise PanosError("reservation changed during continuation")
            self.store.defer(self.job["id"], self.worker)
        self.result["ha"] = topology
        self.event("resources_reserved", keys=keys)

    def traffic(self, firewall):
        data, gaps = {}, []
        for category, read in (
            ("interfaces", firewall.interfaces),
            ("routes", firewall.routes),
            ("bgp_peers", firewall.bgp_peers),
            ("ipsec_tunnels", firewall.tunnels),
            ("sessions", firewall.session_count),
            ("arp", firewall.arp_count),
        ):
            try:
                data[category] = read()
            except PanosUnavailable:
                raise
            except PanosError:
                # An unsupported or unconfigured feature is an explicit gap, never an empty pass.
                gaps.append(category)
        data["gaps"] = gaps
        return data

    def wait_for_jobs(self, firewall):
        deadline = self.clock() + self.request.job_wait_timeout
        while True:
            running = [j for j in firewall.jobs() if j["status"] in ("ACT", "PEND")]
            if not running:
                return
            if self.clock() >= deadline:
                raise PanosError(
                    firewall.serial + " jobs are still running: " + ", ".join(j["type"] for j in running)
                )
            self.event(
                "waiting_for_firewall_jobs",
                serial=firewall.serial,
                jobs=[{"id": j["id"], "type": j["type"]} for j in running],
            )
            self.checkpoint()
            self.wait(15)

    def precheck(self, serial):
        r = self.request
        firewall = self.fw(serial)
        info = firewall.system_info()
        if info["serial"] and info["serial"] != serial:
            raise PanosError(serial + " reported a different serial")
        if info["operational_mode"] not in ("", "normal"):
            raise PanosError(serial + " operational mode is " + info["operational_mode"])
        entry = self.panorama.device(serial)
        if not entry or not entry["connected"]:
            raise PanosError(serial + " is not connected to Panorama")
        self.member(serial)["source"] = {
            "version": info["sw_version"],
            "model": info["model"],
            "hostname": info["hostname"],
            "app_version": info["app_version"],
            "threat_version": info["threat_version"],
            "av_version": info["av_version"],
            "family": r.software_family or entry["family"],
        }
        self.member(serial)["address"] = r.management_addresses.get(serial) or entry.get("address", "")
        if r.approved_models and info["model"] not in r.approved_models:
            raise PanosError(serial + " hardware model is not approved: " + info["model"])
        if info["sw_version"] != r.target_version:
            if r.software_source == "executor" and not self.member(serial)["address"]:
                raise PanosError("no management address for " + serial + "; set management_addresses")
            if info["sw_version"] not in r.allowed_source_versions:
                raise PanosError(
                    serial + " running version " + info["sw_version"] + " is outside allowed_source_versions"
                )
            if r.software_source == "panorama" and not self.member(serial)["source"]["family"]:
                raise PanosError(
                    "Panorama did not report the platform family of " + serial + "; set software_family"
                )
        if r.tech_support and not r.stage_only and info["sw_version"] != r.target_version:
            try:
                self.check_direct(serial)
            except PanosError as exc:
                if not r.tech_support_best_effort:
                    raise
                self.skip_tech_support(serial, str(exc))
        if not firewall.chassis_ready():
            raise PanosError(serial + " chassis is not ready")
        self.wait_for_jobs(firewall)
        # A preload only stages files; uncommitted changes matter for the upgrade itself.
        if not r.stage_only and firewall.pending_changes():
            raise PanosError(serial + " has uncommitted local changes")

    def ha_preflight(self, strict=True):
        states = {s: self.fw(s).ha_state() for s in self.members}
        mode = states[self.request.serial]["mode"]
        problems = []
        if mode not in ("active-passive", "active-active"):
            problems.append("unsupported HA mode: " + (mode or "unknown"))
        for serial, ha in states.items():
            if not ha["enabled"]:
                problems.append(serial + " does not report HA enabled")
            if ha["peer_conn"] != "up":
                problems.append(serial + " HA peer connection is not up")
            self.member(serial).update(role=ha["local"], preemptive=ha["preemptive"])
        roles = sorted(ha["local"] for ha in states.values())
        if mode == "active-passive" and roles != ["active", "passive"]:
            problems.append("active/passive HA requires one active and one passive member")
        if mode == "active-active" and not all(r.startswith("active-") for r in roles):
            problems.append("active/active HA requires both members active")
        same = len({self.version(s) for s in self.members}) == 1
        if same and self.request.ha_policy.require_running_sync and unsynchronized(states.values()):
            problems.append("HA running configuration is not synchronized")
        if problems and strict:
            raise PanosError(problems[0])
        if problems:
            # Staging never touches HA state; the upgrade job enforces these again.
            self.event("ha_preflight_warnings", problems=problems)
        self.ha["config_sync"] = (
            "disabled" if any(h["sync_enabled"] == "no" for h in states.values()) else "enabled"
        )
        self.ha["mode"] = mode
        self.event("ha_preflight_completed", roles={s: ha["local"] for s, ha in states.items()})

    def baseline(self):
        if not self.ha["enabled"]:
            return {self.request.serial: self.traffic(self.fw(self.request.serial))}
        if self.ha["mode"] == "active-passive":
            # Only the active member carries traffic; it is the pair's reference.
            active = next(s for s in self.members if self.member(s)["role"] == "active")
            return {"pair": self.traffic(self.fw(active)), "pair_source": active}
        return {s: self.traffic(self.fw(s)) for s in self.members}

    def upgrade_plan(self):
        r = self.request
        pending = [s for s in self.members if self.version(s) != r.target_version]
        if not self.ha["enabled"]:
            return [{"serial": s, "handoff": False} for s in pending]
        standby_first = r.ha_policy.upgrade_order == "standby_first"

        def rank(serial):
            standby = self.member(serial)["role"] in ("passive", "active-secondary")
            return 0 if standby == standby_first else 1

        plan = []
        for index, serial in enumerate(sorted(pending, key=rank)):
            # Only a passive member upgraded before any failover moves no traffic when suspended.
            quiet = (
                self.ha["mode"] == "active-passive"
                and self.member(serial)["role"] == "passive"
                and index == 0
            )
            plan.append({"serial": serial, "handoff": not quiet})
        return plan

    def f5(self):
        if self.f5_device is None:
            drain = self.request.f5_drain
            self.f5_device = BigIP(
                SSH(
                    self.settings,
                    self.settings.device(drain.device),
                    self.guard,
                    drain.credential_profiles,
                    lambda data: self.audit({**data, "connection": "f5_drain"}),
                )
            )
        return self.f5_device

    def f5_drained(self):
        return bool(self.result.get("f5_drain", {}).get("pending_restore"))

    def f5_selected(self, states):
        wanted = self.request.f5_drain.addresses
        # Recursive listings name addresses relative to "/"; requests use absolute paths.
        states = {"/" + a.lstrip("/"): enabled for a, enabled in states.items()}
        missing = [a for a in wanted if a not in states]
        if missing:
            raise PanosError("F5 virtual addresses not found: " + ", ".join(missing[:20]))
        return {a: e for a, e in states.items() if not wanted or a in wanted}

    def f5_precheck(self):
        drain = self.request.f5_drain
        if not drain:
            return
        if self.ha["enabled"]:
            raise PanosError("f5_drain applies to standalone firewalls")
        f5 = self.f5()
        topology = f5.topology()
        if topology["cluster"]:
            raise PanosError("f5_drain requires a standalone F5; " + drain.device + " is clustered")
        if topology["role"] != "active":
            raise PanosError("F5 " + drain.device + " is not active")
        f5.check_drain()
        states = self.f5_selected(f5.address_states())
        self.result["f5_drain"] = {
            "device": drain.device,
            "address_states": states,
            "to_disable": sorted(a for a, enabled in states.items() if enabled),
            "changed_addresses": [],
            "pending_restore": [],
            "restored": False,
        }
        self.event(
            "f5_precheck_completed", device=drain.device, enabled=len(self.result["f5_drain"]["to_disable"])
        )

    def f5_drain(self):
        drain, state = self.request.f5_drain, self.result["f5_drain"]
        f5 = self.f5()
        self.checkpoint()
        f5.check_drain()
        current = self.f5_selected(f5.address_states())
        baseline = f5.connections()
        threshold = (
            math.floor(baseline * (100 - drain.reduction_percent) / 100)
            if drain.reduction_percent is not None
            else (drain.remaining_connections or 0)
        )
        state.update(initial_connections=baseline, threshold=threshold, timed_out=False)
        self.event("f5_drain_snapshot", connections=baseline, threshold=threshold)
        for address, enabled in current.items():
            if not enabled:
                continue
            self.checkpoint()
            # Record before the command so a lost response still restores this address.
            state["changed_addresses"].append(address)
            state["pending_restore"].append(address)
            self.intent("f5_disable_virtual_address", address=address)
            f5.set_enabled(address, False)
        deadline = self.clock() + drain.timeout_seconds
        plateau = Plateau(drain.plateau_percent, drain.plateau_window_seconds, self.clock(), baseline)
        while True:
            self.checkpoint()
            connections = f5.connections()
            state["final_connections"] = connections
            reason = "threshold" if connections <= threshold else None
            if reason is None and plateau.reached(self.clock(), connections):
                reason = "plateau"
            if plateau.reduction is not None:
                state["window_reduction_percent"] = plateau.reduction
            span = baseline - threshold
            drained = 100 if reason else 100 * (baseline - connections) / span if span > 0 else 0
            self.report("f5_drain", percent=max(0, drained), connections=connections, threshold=threshold)
            self.event("f5_drain_sample", connections=connections, threshold=threshold)
            if reason:
                state["reason"] = reason
                return
            if self.clock() >= deadline:
                state["timed_out"] = True
                self.event("f5_drain_timeout", proceed=drain.proceed_on_timeout)
                if drain.proceed_on_timeout:
                    return
                raise PanosError(f"F5 drain timed out with {connections} connections above {threshold}")
            self.wait(min(5, max(0, deadline - self.clock())))

    def f5_restore(self):
        state = self.result.get("f5_drain")
        if not state or state["restored"]:
            return
        f5 = self.f5()
        for address in state["pending_restore"][:]:
            self.intent("f5_restore_virtual_address", address=address)
            f5.set_enabled(address, True)
            state["pending_restore"].remove(address)
        f5.ssh.tmsh("save /sys config", timeout=180)
        current = self.f5_selected(f5.address_states())
        still = [a for a in state["changed_addresses"] if not current.get(a)]
        if still:
            raise PanosError("F5 virtual addresses are not enabled after restore: " + ", ".join(still[:20]))
        state["restored"] = True
        self.event("f5_restored", device=state["device"], addresses=len(state["changed_addresses"]))

    # Amazon load balancers ------------------------------------------------------------------

    def aws_credentials(self):
        """The job's temporary credentials, decrypted from its secret; never stored in the result."""
        if self.aws_keys is None:
            try:
                vault = Vault(self.store, self.settings.credential_key_file)
                self.aws_keys = json.loads(vault.job_password(self.job["id"]))
            except (Conflict, ValueError, OSError):
                raise AwsError(
                    "the job's AWS credentials are unavailable (they are erased once a job can no longer "
                    "run or resume); submit the job again with aws_credentials"
                ) from None
        return self.aws_keys

    def aws(self, region):
        if region not in self.aws_clients:
            self.aws_clients[region] = self.aws_factory(self.aws_credentials(), region)
        return self.aws_clients[region]

    def aws_drained(self):
        return bool(self.result.get("aws_drain", {}).get("pending_restore"))

    def aws_discover(self):
        """Every target group in the requested regions this firewall is a target of. Read-only."""
        r, drain = self.request, self.request.aws_drain
        entry = self.panorama.device(r.serial) or {}
        seeds = {r.management_addresses.get(r.serial) or entry.get("address", "")}
        try:
            seeds |= set(self.fw(r.serial).addresses())
        except PanosError as exc:
            self.event("aws_firewall_addresses_unavailable", error=str(exc)[:300])
        seeds = sorted(a for a in seeds if is_address(a))
        state = {
            "firewall_addresses": seeds,
            "regions": {},
            "target_groups": [],
            "deregistered": [],
            "pending_restore": [],
            "registered": False,
            "restored": False,
        }
        for region in drain.regions:
            aws = self.aws(region)
            identity = aws.identity()
            self.audit(
                {
                    "kind": "aws",
                    "target": "aws:" + region,
                    "profile": "request:aws_credentials",
                    "outcome": "authenticated",
                    "connection": "aws_drain",
                    "identity": identity["arn"],
                }
            )
            instances = set(drain.instance_ids)
            if not instances and seeds:
                found = aws.interfaces(addresses=seeds, vpc_ids=drain.vpc_ids)
                instances = {e["instance_id"] for e in found if e["instance_id"]}
                if len(instances) > 1:
                    # Overlapping address space: never guess which instance is this firewall.
                    raise AwsError(
                        f"the firewall's addresses are on {len(instances)} EC2 instances in {region} ("
                        + ", ".join(sorted(instances))
                        + "); set aws_drain.instance_ids or aws_drain.vpc_ids"
                    )
            interfaces = aws.interfaces(instance_ids=instances) if instances else []
            # An instance's address is its target only in the VPC of the interface carrying it.
            owned = {}
            for eni in interfaces:
                self.aws_zones[eni["instance_id"]] = eni["zone"]
                for address in eni["addresses"]:
                    owned.setdefault(address, set()).add(eni["vpc"])
            explicit = set(drain.target_addresses)

            def ours(group, item):
                if group["type"] == "instance":
                    return item["id"] in instances
                if item["id"] in explicit or group["vpc"] in owned.get(item["id"], ()):
                    return True
                # Addresses outside every VPC (an on-premises firewall's) are registered with zone all.
                return not instances and item.get("zone") == "all" and item["id"] in seeds

            for group in aws.target_groups(drain.target_group_arns):
                names = {b["name"] for b in group["load_balancers"]}
                if group["type"] not in ("instance", "ip") or not group["load_balancers"]:
                    continue  # a group no load balancer uses carries no traffic
                if drain.load_balancer_names and not names & set(drain.load_balancer_names):
                    continue
                health = aws.health(group["arn"])
                mine = [t for t in health if ours(group, t)]
                if not mine:
                    continue
                attributes = aws.group_attributes(group["arn"])
                isolated = any(
                    not cross_zone(
                        attributes,
                        {} if b["type"] == "application" else aws.balancer_attributes(b["arn"]),
                        b["type"],
                    )
                    for b in group["load_balancers"]
                )
                for item in mine:
                    item["zone"] = item.get("zone") or self.aws_zones.get(item["id"])
                state["target_groups"].append(
                    {
                        "region": region,
                        "arn": group["arn"],
                        "name": group["name"],
                        "type": group["type"],
                        "vpc": group["vpc"],
                        "load_balancers": [
                            {"name": b["name"], "type": b["type"]} for b in group["load_balancers"]
                        ],
                        "cross_zone": not isolated,
                        "deregistration_delay_seconds": int(
                            attributes.get("deregistration_delay.timeout_seconds", "300")
                        ),
                        "targets": [
                            {"id": t["id"], "port": t["port"], "zone": t["zone"], "state": t["state"]}
                            for t in mine
                        ],
                    }
                )
            state["regions"][region] = {
                "account": identity["account"],
                "identity": identity["arn"],
                "instance_ids": sorted(instances),
            }
        if not state["target_groups"]:
            raise AwsError(
                "the firewall is not a target of any load balancer target group in "
                + ", ".join(drain.regions)
                + " (looked for instances "
                + (
                    ", ".join(sorted({i for v in state["regions"].values() for i in v["instance_ids"]}))
                    or "none"
                )
                + " and addresses "
                + (", ".join(sorted(set(seeds) | set(drain.target_addresses))) or "none")
                + "); set aws_drain.instance_ids or aws_drain.target_addresses"
            )
        self.result["aws_drain"] = state
        self.event(
            "aws_targets_discovered",
            target_groups=[
                {"name": g["name"], "region": g["region"], "targets": len(g["targets"])}
                for g in state["target_groups"]
            ],
        )

    def aws_fill_zones(self, aws, group, items):
        """Zones for a capacity check without cross-zone load balancing."""
        if group["type"] == "instance":
            missing = {t["id"] for t in items if not t.get("zone") and t["id"] not in self.aws_zones}
            if missing:
                self.aws_zones.update(aws.instance_zones(missing))
            for item in items:
                item["zone"] = item.get("zone") or self.aws_zones.get(item["id"])
            return
        missing = [t["id"] for t in items if not t.get("zone")]
        if missing:
            found = aws.interfaces(addresses=missing, vpc_ids=[group["vpc"]] if group["vpc"] else ())
            zones = {a: e["zone"] for e in found for a in e["addresses"]}
            for item in items:
                item["zone"] = item.get("zone") or zones.get(item["id"])

    def aws_check_capacity(self, problems=None):
        """Fresh target health per group; refuses when draining would leave too few healthy targets.

        Given a problems list, every group's problems are collected there instead (a read-only check).
        """
        drain, state = self.request.aws_drain, self.result["aws_drain"]
        current = {}
        for group in state["target_groups"]:
            aws = self.aws(group["region"])
            health = aws.health(group["arn"])
            recorded = {key(t) for t in group["targets"]}
            mine = [t for t in health if key(t) in recorded]
            others = [t for t in health if key(t) not in recorded]
            if not group["cross_zone"]:
                for item in mine:
                    item["zone"] = item.get("zone") or next(
                        (t["zone"] for t in group["targets"] if key(t) == key(item)), None
                    )
                self.aws_fill_zones(aws, group, mine + others)
            leaving = [t for t in mine if t["state"] not in GONE]
            found = [
                "target group " + group["name"] + ": " + p
                for p in capacity(leaving, others, drain.min_healthy_remaining, not group["cross_zone"])
            ]
            if found and problems is None:
                raise AwsError(found[0])
            if problems is not None:
                problems += found
            group["healthy_others"] = sum(t["state"] == HEALTHY for t in others)
            for item in group["targets"]:
                item["state"] = next((t["state"] for t in mine if key(t) == key(item)), "not registered")
            current[group["arn"]] = {key(t): t["state"] for t in mine}
        return current

    def aws_check_expiry(self):
        drain = self.request.aws_drain
        expiration = self.aws_credentials().get("expiration")
        if not expiration:
            return
        left = (datetime.fromisoformat(expiration) - datetime.now(timezone.utc)).total_seconds()
        needed = drain.drain_seconds + drain.credential_margin_seconds
        if left < needed:
            raise AwsError(
                f"the AWS credentials expire in {max(0, int(left))} s, too soon to drain and register the "
                f"firewall again (drain_seconds plus credential_margin_seconds is {needed} s); submit the "
                "job again with fresh credentials"
            )

    def aws_precheck(self):
        if not self.request.drains_aws():
            return
        self.aws_check_expiry()
        self.aws_check_capacity()
        self.event(
            "aws_precheck_completed",
            target_groups=[
                {"name": g["name"], "healthy_others": g["healthy_others"]}
                for g in self.result["aws_drain"]["target_groups"]
            ],
        )

    def aws_drain(self):
        """Deregister the firewall's targets, then let connections finish for drain_seconds."""
        drain, state, serial = self.request.aws_drain, self.result["aws_drain"], self.request.serial
        self.checkpoint()
        self.aws_check_expiry()
        current = self.aws_check_capacity()
        state["sessions_before_drain"] = self.fw(serial).session_count()
        self.event("aws_drain_snapshot", sessions=state["sessions_before_drain"])
        for group in state["target_groups"]:
            registered = current[group["arn"]]
            leaving = [
                t
                for t in group["targets"]
                if registered.get(key(t)) is not None and registered[key(t)] not in GONE
            ]
            if not leaving:
                continue
            self.checkpoint()
            items = [
                {
                    "region": group["region"],
                    "target_group": group["arn"],
                    "target_group_name": group["name"],
                    "type": group["type"],
                    "id": t["id"],
                    "port": t["port"],
                    "zone": t["zone"],
                    "state": registered[key(t)],
                }
                for t in leaving
            ]
            # Recorded before the call, so a lost response still registers them again.
            state["deregistered"] += items
            state["pending_restore"] += items
            self.intent(
                "aws_deregister_targets", target_group=group["name"], targets=[t["id"] for t in leaving]
            )
            self.aws(group["region"]).deregister(group["arn"], [target(t, group["type"]) for t in leaving])
        state["drain_started_at"] = now()
        self.event(
            "aws_targets_deregistered", targets=len(state["deregistered"]), seconds=drain.drain_seconds
        )
        deadline, sampled, sessions = self.clock() + drain.drain_seconds, None, None
        while (left := deadline - self.clock()) > 0:
            self.checkpoint()
            if sampled is None or self.clock() - sampled >= 30:
                sampled = self.clock()
                try:
                    sessions = self.fw(serial).session_count()
                except PanosError:
                    sessions = None
            self.report("aws_drain", serial, remaining_seconds=math.ceil(left), sessions=sessions)
            self.wait(min(15, left))
        try:
            state["sessions_after_drain"] = self.fw(serial).session_count()
        except PanosError:
            state["sessions_after_drain"] = None
        self.event("aws_drain_completed", seconds=drain.drain_seconds, sessions=state["sessions_after_drain"])

    def aws_restore(self, wait=True):
        """Register exactly the targets this job deregistered, then wait for those that were healthy."""
        state = self.result.get("aws_drain")
        if not state or state["restored"]:
            return
        if state["pending_restore"]:
            groups = {}
            for item in state["pending_restore"]:
                groups.setdefault((item["region"], item["target_group"], item["type"]), []).append(item)
            for (region, arn, kind), items in groups.items():
                self.intent("aws_register_targets", target_group=arn, targets=[i["id"] for i in items])
                self.aws(region).register(arn, [target(i, kind) for i in items])
                state["pending_restore"] = [i for i in state["pending_restore"] if i not in items]
            state["registered"] = True
            state["registered_at"] = now()
            self.event("aws_targets_registered", targets=len(state["deregistered"]))
        if not wait:
            # Called while stopping: the firewall is unchanged and back in its target groups.
            return
        timeout = self.request.aws_drain.healthy_timeout_seconds
        wanted = [i for i in state["deregistered"] if i["state"] == HEALTHY]
        deadline = self.clock() + timeout
        while True:
            self.checkpoint()
            health = {}
            for region, arn in {(i["region"], i["target_group"]) for i in wanted}:
                for item in self.aws(region).health(arn):
                    health[(arn, *key(item))] = item["state"]
            waiting = [i for i in wanted if health.get((i["target_group"], *key(i))) != HEALTHY]
            self.report("aws_restore", healthy=len(wanted) - len(waiting), targets=len(wanted))
            if not waiting:
                break
            if self.clock() >= deadline:
                raise AwsError(
                    f"targets were registered again but are not healthy after {timeout} s: "
                    + ", ".join(
                        f"{i['target_group_name']} {i['id']} ({health.get((i['target_group'], *key(i)), 'missing')})"
                        for i in waiting[:20]
                    )
                )
            self.wait(min(10, max(1, deadline - self.clock())))
        state["restored"] = True
        state["healthy_at"] = now()
        self.event("aws_restored", targets=len(state["deregistered"]))

    def aws_balance(self):
        """After balance_wait_seconds, the firewall's active sessions (the median of three readings)
        must be within session_tolerance_percent of its count just before the drain."""
        drain, state, serial = self.request.aws_drain, self.result["aws_drain"], self.request.serial
        before = state.get("sessions_before_drain")
        tolerance = drain.session_tolerance_percent
        record = state["balance"] = {
            "sessions_before_drain": before,
            "tolerance_percent": tolerance,
            "wait_seconds": drain.balance_wait_seconds,
        }
        try:
            self.hold("aws_balance_wait", drain.balance_wait_seconds)
            samples = []
            for index in range(3):
                if index:
                    self.checkpoint()
                    self.wait(10)
                try:
                    samples.append(self.fw(serial).session_count())
                except PanosError:
                    samples.append(None)
        except CancelRequested:
            # The firewall is upgraded, validated and registered: a cancel only skips the check.
            record["skipped"] = "cancel requested"
            self.event("aws_balance_skipped", reason="cancel requested")
            return
        values = sorted(v for v in samples if v is not None)
        health = {}
        for group in state["target_groups"]:
            for item in self.aws(group["region"]).health(group["arn"]):
                health[(group["arn"], *key(item))] = item["state"]
        unhealthy = [
            f"{i['target_group_name']} {i['id']}"
            for i in state["deregistered"]
            if i["state"] == HEALTHY and health.get((i["target_group"], *key(i))) != HEALTHY
        ]
        record.update(samples=samples, unhealthy_targets=unhealthy)
        problems = ["targets no longer healthy: " + ", ".join(unhealthy[:20])] if unhealthy else []
        if not values:
            problems.append("the firewall did not report its session count")
        elif not before:
            record["sessions"] = values[len(values) // 2]
            record["note"] = "no sessions before the drain to compare with"
        else:
            after = record["sessions"] = values[len(values) // 2]
            change = record["change_percent"] = round(100 * (after - before) / before, 1)
            if abs(change) > tolerance:
                problems.append(
                    f"{after} sessions is {change:+}% from {before} before the drain; "
                    f"within {tolerance:g}% required"
                )
        record["passed"] = not problems
        if problems:
            record["problems"] = problems
        self.event("aws_balance_checked", **record)
        if problems and drain.on_unbalanced == "fail":
            raise AwsError("traffic has not balanced back: " + "; ".join(problems))

    def prevalidate(self):
        preload = self.request.stage_only
        for serial in self.members:
            self.precheck(serial)
        if self.ha["enabled"]:
            self.ha_preflight(strict=not preload)
        if not preload:
            self.f5_precheck()
        self.result["pre_validation"] = {"traffic": {} if preload else self.baseline()}
        self.result["upgrade_plan"] = self.upgrade_plan()
        if not preload and self.result["upgrade_plan"]:
            # Nothing is drained for a firewall already on the target.
            self.aws_precheck()
        self.event("pre_validation_completed", plan=self.result["upgrade_plan"])

    def backup(self, serial):
        r = self.request
        if not (r.config_backup or r.tech_support):
            return
        directory = under(self.settings.backup_root, r.backup_directory or "panos/" + serial)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        firewall = self.fw(serial)
        prefix = self.job["id"] + "-" + serial
        if r.config_backup:
            self.event("config_backup_started", serial=serial)
            path = directory / (prefix + "-running-config.xml")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(firewall.running_config())
                stream.flush()
                os.fsync(stream.fileno())
            self.artifact(serial, "config", path, "panos-running-config-xml")
        # Skipped already when the precheck could not reach the firewall (tech_support_best_effort).
        if r.tech_support and serial not in self.result.get("tech_support_skipped", {}):
            self.event("tech_support_backup_started", serial=serial)
            path = directory / (prefix + "-techsupport.tgz")

            started = self.clock()

            def wait(seconds):
                self.report("tech_support", serial, elapsed_seconds=round(self.clock() - started))
                self.checkpoint()
                self.wait(seconds)

            def collect():
                # Panorama cannot export it for a managed firewall: fetch it from the firewall directly.
                try:
                    self.direct(serial).tech_support(path, r.tech_support_timeout, wait, self.clock)
                except PanosError:
                    path.unlink(missing_ok=True)  # never keep a partial download
                    raise
                self.artifact(serial, "tech_support", path)

            self.collect_tech_support(serial, collect)

    def wait_job(self, job_id, timeout, label, cancellable, node, serial=None):
        deadline = self.clock() + timeout
        serial = serial or getattr(node, "serial", None)
        while True:
            if cancellable:
                self.checkpoint()
            try:
                job = node.job(job_id)
                if job["status"] == "FIN":
                    return job
                # PAN-OS reports a running job's progress as a whole percent.
                value = job["progress"]
                percent = float(value) if value.replace(".", "", 1).isdigit() else None
                self.report(label, serial, percent, job=job_id, status=job["status"])
            except PanosError:
                # Panorama may briefly lose the firewall; the job keeps running on the device.
                pass
            if self.clock() >= deadline:
                raise PanosError(label + " job " + str(job_id) + " did not finish before timeout")
            self.wait(10)

    def required_versions(self, serial, available):
        """Extra versions, then the feature release's base image when the source offers one, then the target.

        Base releases are not always X.Y.0 (12.1's base is 12.1.2). A release flagged Base wins;
        otherwise the base is the lowest offered release of the target's feature release below it.
        """
        r = self.request
        needed = list(r.download_versions)
        feature = feature_release(r.target_version)
        if r.auto_base_image and feature_release(self.version(serial)) != feature:
            lower = sorted(
                (
                    v
                    for v in available
                    if feature_release(v) == feature and version_key(v) < version_key(r.target_version)
                ),
                key=version_key,
            )
            flagged = [v for v in lower if available[v].get("base")]
            base = flagged[0] if flagged else lower[0] if lower else None
            if base and base not in needed:
                needed.insert(0, base)
        return needed + [r.target_version]

    def repository_versions(self, family):
        """Versions Panorama holds or offers for this platform family, mapped to filenames."""
        files = self.panorama.repository()
        if self.request.panorama_download:
            try:
                files = {**files, **self.panorama.repository(refresh=True)}
            except PanosUnavailable:
                raise
            except PanosError as exc:
                # An offline Panorama can still hold manually uploaded files.
                self.event("panorama_software_check_failed", error=str(exc)[:300])
        prefix = "PanOS_" + family + "-"
        return {
            f[len(prefix) :]: {"filename": f, **info} for f, info in files.items() if f.startswith(prefix)
        }

    def stage(self, serial):
        self.checkpoint()
        if self.request.software_source == "panorama":
            needed = self.push_from_panorama(serial)
        elif self.request.software_source == "executor":
            needed = self.push_from_executor(serial)
        else:
            needed = self.download_on_firewall(serial)
        versions = self.fw(serial).software()
        missing = [v for v in needed if not versions.get(v, {}).get("downloaded")]
        uploaded = self.member(serial)["software"].get("uploaded", [])
        if missing and not versions and set(missing) <= set(uploaded):
            # Without update information the firewall lists nothing, even after an upload. The
            # Panorama upload job is the evidence; the install job fails if an image is absent.
            self.member(serial)["software"]["verified_by"] = self.request.software_source + "_upload"
            self.event("software_listing_unavailable", serial=serial, versions=missing)
        elif missing:
            raise PanosError(serial + " does not report software as downloaded: " + ", ".join(missing))
        self.event("software_staged", serial=serial, versions=needed)

    def clean_images(self, serial, needed=()):
        """With clean_old_images, delete downloaded images the firewall no longer needs.

        Deleting an unused image never changes what the firewall runs: a refused delete is
        reported, and the upgrade carries on.
        """
        if not self.request.clean_old_images:
            return
        self.phase = "clean_old_images"
        firewall = self.fw(serial)
        running = self.member(serial)["source"]["version"]
        listing = firewall.software()
        cleanup = self.member(serial)["image_cleanup"] = {"kept": {}, "deleted": [], "not_deleted": {}}
        current = sorted(v for v, e in listing.items() if e.get("current"))
        if not listing:
            # Without update information PAN-OS lists no images, so nothing can be chosen safely.
            cleanup["skipped"] = "the firewall lists no software (no update information)"
        elif current and current != [running]:
            cleanup["skipped"] = "the software listing marks " + ", ".join(current) + " as current"
        if cleanup.get("skipped"):
            self.event("image_cleanup_skipped", serial=serial, reason=cleanup["skipped"])
            return
        cleanup["kept"], old = old_images(listing, running, set(needed), self.request.target_version)
        self.event("image_cleanup_selected", serial=serial, kept=cleanup["kept"], old=old)
        if not old:
            return
        # A running download or install may be using an image.
        self.wait_for_jobs(firewall)
        for version in old:
            self.checkpoint()
            self.intent("image_delete", serial=serial, version=version)
            try:
                job_id = firewall.delete_software(version)
                if job_id is not None:
                    job = self.wait_job(job_id, 600, "image_delete", False, firewall)
                    if job["result"] != "OK":
                        raise PanosError(job["details"] or "delete job failed")
            except PanosUnavailable:
                raise
            except PanosError as exc:
                cleanup["not_deleted"][version] = str(exc)[:300]
                self.event("image_delete_failed", serial=serial, version=version, error=str(exc)[:300])
        # The listing afterwards is the evidence of what was deleted.
        after = firewall.software()
        if not after:
            cleanup["unverified"] = [v for v in old if v not in cleanup["not_deleted"]]
        else:
            for version in old:
                if after.get(version, {}).get("downloaded"):
                    cleanup["not_deleted"].setdefault(version, "still listed as downloaded after the delete")
                else:
                    cleanup["not_deleted"].pop(version, None)
                    cleanup["deleted"].append(version)
        self.event("image_cleanup_completed", serial=serial, deleted=cleanup["deleted"])

    def download_on_firewall(self, serial):
        r = self.request
        firewall = self.fw(serial)
        self.phase = "software_check"
        versions = firewall.software(refresh=True)
        needed = self.required_versions(serial, versions)
        missing = [v for v in needed if v not in versions]
        if missing:
            raise PanosError("software not offered to " + serial + ": " + ", ".join(missing))
        self.clean_images(serial, needed)
        self.member(serial)["software"] = {
            "source": "update_server",
            "required": needed,
            "already_downloaded": [v for v in needed if versions[v]["downloaded"]],
        }
        self.event("software_check_completed", serial=serial)
        for version in needed:
            if versions[version]["downloaded"]:
                continue
            self.checkpoint()
            self.event("software_download_started", serial=serial, version=version)
            job_id = firewall.enqueue(download(version))
            job = self.wait_job(job_id, r.download_timeout, "software_download", True, firewall)
            if job["result"] != "OK":
                raise PanosError("download of " + version + " to " + serial + " failed: " + job["details"])
            self.event("software_download_completed", serial=serial, version=version, job=job_id)
        return needed

    def push_from_panorama(self, serial):
        r = self.request
        self.phase = "panorama_repository"
        # No update-server check on the firewall: it may have no internet access.
        versions = self.fw(serial).software()
        family = self.member(serial)["source"]["family"]
        needed = self.required_versions(serial, self.repository_versions(family))
        self.clean_images(serial, needed)
        files = {v: "PanOS_" + family + "-" + v for v in needed}
        self.member(serial)["software"] = {
            "source": "panorama",
            "required": needed,
            "files": files,
            "already_downloaded": [v for v in needed if versions.get(v, {}).get("downloaded")],
            "uploaded": [],
        }
        self.event("software_check_completed", serial=serial)
        for version in needed:
            if versions.get(version, {}).get("downloaded"):
                continue
            self.repository_file(files[version])
            self.checkpoint()
            self.event("software_upload_started", serial=serial, version=version, file=files[version])
            job_id = self.panorama.enqueue(repository_upload(files[version], serial))
            job = self.wait_job(job_id, r.download_timeout, "software_upload", True, self.panorama, serial)
            if job["result"] != "OK":
                raise PanosError(
                    "upload of " + files[version] + " to " + serial + " failed: " + job["details"]
                )
            self.member(serial)["software"]["uploaded"].append(version)
            self.event("software_upload_completed", serial=serial, version=version, job=job_id)
        return needed

    def warnings(self):
        cleanups = [m.get("image_cleanup", {}) for m in self.result.get("members", {}).values()]
        balance = self.result.get("aws_drain", {}).get("balance")
        return (
            bool(self.result.get("tech_support_skipped"))
            or any(c.get("not_deleted") or c.get("skipped") or c.get("unverified") for c in cleanups)
            or bool(balance and not balance.get("passed"))
        )

    def skip_tech_support(self, serial, reason):
        """Record a tech support file not collected under tech_support_best_effort."""
        self.result.setdefault("tech_support_skipped", {})[serial] = reason[:500]
        self.event("tech_support_skipped", serial=serial, reason=reason[:500])

    def collect_tech_support(self, serial, action):
        """With tech_support_best_effort, a failed collection is recorded and the upgrade carries on
        (the job then completes with warnings); otherwise it fails the job. Cancellation and lost
        ownership are never swallowed."""
        try:
            action()
        except (DeviceError, PanosError) as exc:
            if not self.request.tech_support_best_effort:
                raise
            self.skip_tech_support(serial, str(exc) or type(exc).__name__)

    def check_direct(self, serial):
        """The tech support file comes from the firewall's own management API (Panorama cannot export
        it), so prove that connection works before anything changes."""
        address = self.member(serial)["address"]
        hint = (
            "; give an HTTP credential profile for the firewall (firewall_credential_profiles, or a "
            "profile whose targets name its serial or address), or set tech_support false"
        )
        if not address:
            raise PanosError(
                "the tech support file is downloaded from " + serial + " directly, but Panorama reported no "
                "management address; set management_addresses" + hint
            )
        try:
            self.direct(serial).connect()
        except PanosError as exc:
            raise PanosError(
                "the tech support file is downloaded from "
                + serial
                + " directly at "
                + address
                + ", which failed ("
                + str(exc)
                + ")"
                + hint
            ) from None
        self.event("firewall_direct_access_checked", serial=serial, address=address)

    def direct(self, serial):
        """Client for one firewall's own management API: executor image uploads and tech support files."""
        if serial not in self.direct_clients:
            address = self.member(serial)["address"]
            host = "[" + address + "]" if ":" in address else address
            target = HTTPTarget(
                id="panos-" + serial,
                base_url="https://" + host,
                auth_probe_path="/api/",
                auth_probe_params={"type": "version"},
                ca_file=str(self.settings.firewall_ca_file) if self.settings.firewall_ca_file else None,
                # Firewalls present self-signed certificates: pin the first one unless a CA is configured.
                tls="verify" if self.settings.firewall_ca_file else "pin",
            )
            self.direct_clients[serial] = Panorama(
                self.settings,
                self.store,
                target,
                self.request.firewall_credential_profiles,
                self.guard,
                lambda data: self.audit({**data, "connection": "firewall_direct"}),
                aliases=(serial, address),
            )
        return self.direct_clients[serial]

    def push_from_executor(self, serial):
        r = self.request
        self.phase = "executor_upload"
        member = self.member(serial)
        family = member["source"]["family"]
        images = {i.version: i for i in r.images if i.family == family}
        needed = self.required_versions(serial, {v: {} for v in images})
        missing = [v for v in needed if v not in images]
        if missing:
            raise PanosError(f"no executor image for {serial} (family {family}): " + ", ".join(missing))
        self.clean_images(serial, needed)
        versions = self.fw(serial).software()
        member["software"] = {
            "source": "executor",
            "required": needed,
            "files": {v: images[v].name for v in needed},
            "already_downloaded": [],
            "uploaded": [],
        }
        self.event("software_check_completed", serial=serial)
        for version in needed:
            image, entry = images[version], versions.get(version, {})
            if entry.get("downloaded") and entry.get("sha256") in ("", "(null)", image.sha256):
                member["software"]["already_downloaded"].append(version)
                continue
            self.checkpoint()
            self.report("image_cache", serial, file=image.name)
            local = cached_image(self.settings, image, self.job["id"], self.checkpoint)
            if not local.is_file() or digest(local) != image.sha256:
                raise PanosError("executor image missing or SHA-256 mismatch: " + image.name)
            size = local.stat().st_size

            def sent(done, total=size, file=image.name, serial=serial):
                self.report(
                    "upload",
                    serial,
                    min(100, 100 * done / total) if total else 0,
                    force=done >= total,
                    file=file,
                    bytes=min(done, total),
                    total_bytes=total,
                )
                self.checkpoint()

            self.event(
                "software_upload_started", serial=serial, version=version, file=image.name, source="executor"
            )
            outcome = self.direct(serial).import_software(local, timeout=r.download_timeout, progress=sent)
            if not outcome["ok"]:
                # The firewall's web front end can answer 504 on a large import that still completes.
                self.event("software_import_unconfirmed", serial=serial, message=outcome["message"])
            self.wait_imported(serial, version, image.sha256, confirmed=outcome["ok"])
            member["software"]["uploaded"].append(version)
            self.event("software_upload_completed", serial=serial, version=version)
        return needed

    def wait_imported(self, serial, version, sha256, confirmed):
        """Wait for the firewall to list an imported image, and reject a different checksum."""
        deadline = self.clock() + (
            min(600, self.request.download_timeout) if confirmed else self.request.download_timeout
        )
        while True:
            self.checkpoint()
            try:
                listing = self.fw(serial).software()
            except PanosError:
                listing = None
            entry = (listing or {}).get(version, {})
            if entry.get("sha256") not in (None, "", "(null)", sha256):
                raise PanosError(serial + " reports a different SHA-256 for " + version)
            if entry.get("downloaded"):
                return
            if confirmed and listing == {}:
                # No update information yet; stage() accepts the confirmed import as evidence.
                return
            if self.clock() >= deadline:
                raise PanosError(serial + " did not list " + version + " after the upload")
            self.report("upload_confirmation", serial, status="waiting for the firewall to list " + version)
            self.wait(20)

    def repository_file(self, filename):
        """Make sure Panorama's shared software repository holds filename."""
        r = self.request
        files = self.panorama.repository()
        if files.get(filename, {}).get("available"):
            return
        if not r.panorama_download:
            raise PanosError(filename + " is not in Panorama's software repository")
        if filename not in files:
            try:
                files = self.panorama.repository(refresh=True)
            except PanosUnavailable:
                raise
            except PanosError as exc:
                # An offline Panorama can still hold manually uploaded files.
                self.event("panorama_software_check_failed", error=str(exc)[:300])
            if filename not in files:
                raise PanosError("Panorama does not offer " + filename + "; upload it or set software_family")
            if files[filename]["available"]:
                return
        self.event("panorama_download_started", file=filename)
        try:
            job_id = self.panorama.enqueue(repository_download(filename))
        except PanosUnavailable:
            raise
        except PanosError:
            # Another job may already be downloading the same file into the shared repository.
            if not any(
                j["status"] in ("ACT", "PEND") and "downl" in j["type"].lower() for j in self.panorama.jobs()
            ):
                raise
            deadline = self.clock() + r.download_timeout
            while not self.panorama.repository().get(filename, {}).get("available"):
                if self.clock() >= deadline:
                    raise PanosError("Panorama download of " + filename + " did not finish before timeout")
                self.checkpoint()
                self.wait(15)
            self.event("panorama_download_completed", file=filename, shared=True)
            return
        job = self.wait_job(job_id, r.download_timeout, "panorama_download", True, self.panorama)
        if job["result"] != "OK":
            raise PanosError("Panorama download of " + filename + " failed: " + job["details"])
        self.event("panorama_download_completed", file=filename, job=job_id)

    def wait_ha(self, serial, done, timeout, error):
        deadline = self.clock() + timeout
        while True:
            try:
                ha = self.fw(serial).ha_state()
                if done(ha):
                    return ha
            except PanosError:
                pass
            if self.clock() >= deadline:
                raise PanosError(error)
            self.wait(5)

    def preemption(self, value):
        """Set preemption on members that had it enabled (value "no"), or restore it (None)."""
        r = self.request
        state = self.result.setdefault("preemption", {})
        for serial in self.members:
            original = self.member(serial).get("preemptive")
            entry = state.setdefault(serial, {"original": original, "current": original})
            wanted = value if value is not None else entry["original"]
            if original != "yes" or entry["current"] == wanted:
                continue
            firewall = self.fw(serial)
            self.checkpoint()
            entry["current"] = "changing"
            self.intent("preemption_" + ("disable" if wanted == "no" else "restore"), serial=serial)
            firewall.set_config(HA_ELECTION, "<preemptive>" + wanted + "</preemptive>")
            job = self.wait_job(firewall.commit(), r.commit_timeout, "commit", False, firewall)
            if job["result"] != "OK":
                raise PanosError("commit on " + serial + " failed: " + job["details"])
            self.wait_ha(
                serial,
                lambda h: h["preemptive"] == wanted,
                120,
                serial + " does not report preemptive " + wanted,
            )
            entry["current"] = wanted
            self.event("preemption_committed", serial=serial, preemptive=wanted)

    def suspend(self, serial):
        member = self.member(serial)
        if member.get("suspended"):
            return
        # Never suspend both members: the peer must be functional and ready to carry traffic.
        other = self.fw(self.peer_of(serial)).ha_state()
        if not functional(other["local"]) or other["peer_conn"] != "up":
            raise PanosError("refusing to suspend " + serial + ": its peer is not functional")
        member["suspended"] = True
        self.intent("ha_suspend", serial=serial)
        self.fw(serial).command(SUSPEND)
        self.wait_ha(
            serial,
            lambda h: h["local"] == "suspended" and carries(h["peer_state"]),
            300,
            serial + " HA suspend did not complete with its peer active",
        )
        self.event("ha_suspended", serial=serial)

    def make_functional(self, serial):
        member = self.member(serial)
        if not member.get("suspended"):
            return
        self.intent("ha_functional", serial=serial)
        self.fw(serial).command(FUNCTIONAL)
        self.wait_ha(
            serial,
            lambda h: functional(h["local"]) and h["peer_conn"] == "up",
            600,
            serial + " did not return to a functional HA state",
        )
        member["suspended"] = False
        self.event("ha_functional", serial=serial)

    def failback(self, serial, survivor):
        # Traffic returns to the member that was carrying it; the failing survivor stays suspended.
        self.event("failback_started", serial=serial, survivor=survivor)
        self.make_functional(serial)
        self.suspend(survivor)
        self.event("failback_completed", serial=serial, survivor=survivor)

    def handoff(self, serial):
        """Move traffic off serial, then prove its peer carries it before serial is upgraded."""
        survivor = self.peer_of(serial)
        phase = "handoff:" + serial
        action = self.take(phase)
        if action:
            # A gate here followed any failback: return the survivor to service and hand off again.
            self.make_functional(survivor)
        self.checkpoint()
        self.suspend(serial)
        if action == "accept":
            return
        self.validate(
            phase,
            lambda: self.pair_sample(suspended={serial}),
            failback=(lambda: self.failback(serial, survivor)) if self.request.ha_policy.failback else None,
        )

    def install(self, serial):
        r = self.request
        firewall = self.fw(serial)
        self.checkpoint()
        member = self.member(serial)
        member["install"] = {"version": r.target_version, "status": "started"}
        self.intent("install", serial=serial, version=r.target_version)
        job_id = firewall.enqueue(install(r.target_version))
        member["install"]["job"] = job_id
        self.event("install_enqueued", serial=serial, job=job_id)
        # An install cannot safely be interrupted. Observe completion before honoring cancellation.
        job = self.wait_job(job_id, r.install_timeout, "install", False, firewall)
        if job["result"] != "OK":
            member["install"]["status"] = "failed"
            raise PanosError(
                "install of " + r.target_version + " on " + serial + " failed: " + job["details"]
            )
        member["install"]["status"] = "completed"
        self.event("install_completed", serial=serial, job=job_id)
        self.checkpoint()

    def reboot(self, serial):
        r = self.request
        firewall = self.fw(serial)
        member = self.member(serial)
        self.checkpoint()
        member["reboot_requested_at"] = datetime.now(timezone.utc).isoformat()
        start = self.clock()
        self.intent("reboot", serial=serial, version=r.target_version)
        try:
            firewall.command(RESTART)
        except PanosUnavailable:
            # Restart can drop the proxied session. Only a new boot on the target verifies it.
            self.event("reboot_response_uncertain", serial=serial)
        deadline = start + r.reboot_timeout
        while self.clock() < deadline:
            self.wait(15)
            self.report(
                "reboot",
                serial,
                elapsed_seconds=round(self.clock() - start),
                timeout_seconds=r.reboot_timeout,
                status="waiting for a new boot on " + r.target_version,
            )
            try:
                info = firewall.system_info()
            except PanosError:
                continue
            uptime = info["uptime_seconds"]
            if (
                info["sw_version"] == r.target_version
                and uptime is not None
                and uptime <= self.clock() - start + 120
            ):
                member["boot_verified"] = {"version": info["sw_version"], "uptime_seconds": uptime}
                self.event("reboot_completed", serial=serial)
                if self.ha["enabled"] and member.get("suspended"):
                    self.after_reboot(serial)
                return
        raise PanosError(serial + ": a new boot on the target version was not verified before timeout")

    def after_reboot(self, serial):
        """Handle a member that its reboot returned to service.

        PAN-OS 12.1.6 brings a suspended member back (passive, or active in active/active)
        when it reboots. By default it is validated in place and suspended only if that
        validation fails; suspend_until_validated suspends it again first.
        """
        ha = self.wait_ha(
            serial,
            lambda h: h["local"] == "suspended" or functional(h["local"]),
            600,
            serial + " did not reach a stable HA state after the reboot",
        )
        if ha["local"] == "suspended":
            return
        member = self.member(serial)
        member["suspended"] = False
        member["returned_to_service_as"] = ha["local"]
        self.event("ha_returned_to_service_after_reboot", serial=serial, state=ha["local"])
        if self.request.ha_policy.after_reboot == "suspend_until_validated":
            self.resuspend(serial, ha["local"])

    def resuspend(self, serial, state):
        other = self.fw(self.peer_of(serial)).ha_state()
        if not functional(other["local"]) or other["peer_conn"] != "up":
            raise PanosError(serial + " returned to service after its reboot and its peer cannot take over")
        self.member(serial)["suspended"] = True
        self.intent("ha_resuspend", serial=serial, state=state)
        self.fw(serial).command(SUSPEND)
        self.wait_ha(
            serial,
            lambda h: h["local"] == "suspended" and carries(h["peer_state"]),
            300,
            serial + " could not be suspended again after its reboot",
        )
        self.event("ha_resuspended", serial=serial, returned_as=state)

    def suspend_failed(self, serial):
        """Take a member that failed validation out of service, if its peer can carry traffic."""
        if not self.member(serial).get("suspended"):
            self.event("suspending_after_failed_validation", serial=serial)
            self.suspend(serial)

    def system_sample(self, serial):
        r = self.request
        firewall = self.fw(serial)
        critical, findings = [], []
        info = firewall.system_info()
        if info["sw_version"] != r.target_version:
            critical.append("running version is " + info["sw_version"])
        if info["operational_mode"] not in ("", "normal"):
            critical.append("operational mode is " + info["operational_mode"])
        if not firewall.chassis_ready():
            critical.append("chassis is not ready")
        commits = sorted(
            (j for j in firewall.jobs() if j["type"].lower() == "autocom"), key=lambda j: j["id"]
        )
        if not commits:
            findings.append(
                {"category": "auto_commit", "change": "no auto-commit job reported", "serial": serial}
            )
        elif commits[-1]["status"] != "FIN":
            critical.append("auto-commit is still running")
        elif commits[-1]["result"] != "OK":
            critical.append("auto-commit failed: " + commits[-1]["details"][:300])
        entry = self.panorama.device(serial)
        if not entry or not entry["connected"]:
            critical.append("firewall is not connected to Panorama")
        elif entry["sw_version"] != r.target_version:
            critical.append("Panorama reports version " + entry["sw_version"])
        source = self.member(serial)["source"]
        for key in ("app_version", "threat_version", "av_version"):
            if source.get(key) and info.get(key) and source[key] != info[key]:
                findings.append(
                    {
                        "category": "content",
                        "change": key + " changed",
                        "objects": [info[key]],
                        "serial": serial,
                    }
                )
        self.member(serial)["post_system"] = info
        return [serial + ": " + c for c in critical], findings

    def pair_sample(self, suspended=frozenset()):
        """HA state of every member plus traffic on each member that should carry it."""
        r = self.request
        critical, findings = [], []
        carriers = [r.serial]
        if self.ha["enabled"]:
            states = {s: self.fw(s).ha_state() for s in self.members}
            for serial, ha in states.items():
                if serial in suspended:
                    if ha["local"] != "suspended":
                        critical.append(serial + " is not suspended")
                elif not functional(ha["local"]):
                    critical.append(serial + " HA state is " + (ha["local"] or "unknown"))
                elif ha["peer_conn"] != "up":
                    critical.append(serial + " HA peer connection is " + (ha["peer_conn"] or "unknown"))
            serving = [s for s in self.members if s not in suspended]
            carriers = [s for s in serving if carries(states[s]["local"])]
            if self.ha["mode"] == "active-passive" and len(carriers) != 1:
                critical.append("active/passive HA requires exactly one active member")
            if self.ha["mode"] == "active-active" and carriers != serving:
                critical.append("every functional active/active member must be active")
            if (
                not suspended
                and len({self.version(s) for s in self.members}) == 1
                and r.ha_policy.require_running_sync
                and unsynchronized(states.values())
            ):
                critical.append("HA running configuration is not synchronized")
            if critical:
                return critical, []
        baselines = self.result["pre_validation"]["traffic"]
        post = self.result.setdefault("post_validation", {})
        policy = r.validation_policy
        if self.f5_drained() or self.aws_drained():
            # Drained on purpose: session and ARP counts are only meaningful after the restore.
            policy = policy.model_copy(update={"min_session_percent": None, "min_arp_percent": None})
        for serial in carriers:
            current = self.traffic(self.fw(serial))
            failures, items, metrics = compare(baselines.get(serial, baselines.get("pair")), current, policy)
            critical += [serial + ": " + f for f in failures]
            findings += [{**f, "serial": serial} for f in items]
            post[serial] = {"traffic": current, "metrics": metrics}
        return critical, findings

    def member_steps(self, serial, handoff):
        steps = []
        if handoff:
            steps.append(("handoff:" + serial, partial(self.handoff, serial)))
        elif self.ha["enabled"]:
            steps.append(("suspend:" + serial, partial(self.suspend, serial)))
        steps += [
            ("install:" + serial, partial(self.install, serial)),
            ("reboot:" + serial, partial(self.reboot, serial)),
            ("settle:" + serial, self.settle),
        ]
        # A member its reboot returned to service is suspended only when its validation fails.
        failed = partial(self.suspend_failed, serial) if self.ha["enabled"] else None
        system = "validate_system:" + serial
        steps.append(
            (system, lambda: self.validate(system, partial(self.system_sample, serial), failback=failed))
        )
        if self.ha["enabled"]:
            steps.append(("functional:" + serial, partial(self.make_functional, serial)))
        traffic = "validate_traffic:" + serial
        # In active/passive the upgraded member is passive here, so a traffic failure is the peer's.
        traffic_failed = failed if self.ha["enabled"] and self.ha["mode"] == "active-active" else None

        def validate_traffic():
            self.validate(traffic, self.pair_sample, failback=traffic_failed)
            self.member(serial)["validated"] = True

        steps.append((traffic, validate_traffic))
        return steps

    def planned_steps(self):
        """Every remaining step, in order, so pollers see a real total."""
        r = self.request
        plan = self.result["upgrade_plan"]
        serials = [item["serial"] for item in plan]
        on_target = [s for s in self.members if s not in serials] if r.clean_old_images else []
        cleans = [("clean_images:" + s, partial(self.clean_images, s)) for s in on_target]
        if not plan:
            if r.stage_only:
                return cleans
            self.result["already_on_target"] = True
            return cleans + [
                ("validate_current", lambda: self.validate("validate_current", self.pair_sample))
            ]
        steps = [] if r.stage_only else [("backup:" + s, partial(self.backup, s)) for s in serials]
        steps += cleans
        steps += [("stage:" + s, partial(self.stage, s)) for s in serials]
        if r.stage_only:
            return steps
        preemption = self.ha["enabled"] and r.ha_policy.disable_preemption
        if preemption:
            steps.append(("preemption_disable", partial(self.preemption, "no")))
        if r.f5_drain:
            steps.append(("f5_drain", self.f5_drain))
        if r.drains_aws():
            steps.append(("aws_drain", self.aws_drain))
        for index, item in enumerate(plan):
            if index and r.stabilization_seconds:
                # The first member passed validation; let the pair settle before touching its peer.
                wait = partial(self.hold, "stabilization", r.stabilization_seconds)
                steps.append(("stabilize_before:" + item["serial"], wait))
            steps += self.member_steps(item["serial"], item["handoff"])
        if preemption:
            steps.append(("preemption_restore", partial(self.preemption, None)))
        if r.f5_drain:
            steps.append(("f5_restore", self.f5_restore))
            steps.append(("validate_restored", lambda: self.validate("validate_restored", self.pair_sample)))
        if r.drains_aws():
            steps.append(("aws_restore", self.aws_restore))
            steps.append(("aws_balance", self.aws_balance))
        if self.ha["enabled"]:
            steps.append(("validate_final", lambda: self.validate("validate_final", self.pair_sample)))
        return steps

    def upgrade(self):
        self.setup()
        r = self.request
        self.reserve()
        self.checkpoint()
        self.decision = self.store.apply_decision(self.job["id"], self.worker)
        self.result["plan"] = r.plan()
        self.step("prevalidate", self.prevalidate)
        steps = self.planned_steps()
        progress = self.result.setdefault("progress", {})
        done = len(self.result["completed_steps"])
        progress.update(steps_total=done + sum(key not in self.result["completed_steps"] for key, _ in steps))
        progress.update(steps_completed=done, percent=round(100 * done / progress["steps_total"]))
        for key, action in steps:
            self.step(key, action)
        if r.stage_only:
            self.result["preloaded"] = True
            return
        self.result["validated_version"] = r.target_version
        self.result["validation_accepted"] = True

    def restore_service(self):
        # Before an install or reboot, an unchanged member returns to service and preemption is
        # restored. Upgraded but unvalidated members stay suspended so the peer keeps traffic.
        members = self.result.get("members", {})
        for serial, member in members.items():
            if member.get("suspended") and not staged(member):
                self.make_functional(serial)
        unchanged = not any(staged(m) for m in members.values())
        if unchanged and any(
            p["current"] != p["original"] for p in self.result.get("preemption", {}).values()
        ):
            self.preemption(None)
        # An unchanged firewall can take traffic again; an upgraded but unvalidated one stays drained.
        if unchanged and self.f5_drained():
            self.f5_restore()
        if unchanged and self.aws_drained():
            self.aws_restore(wait=False)

    def close(self):
        if self.panorama is not None:
            self.panorama.close()
        for client in self.direct_clients.values():
            client.close()
