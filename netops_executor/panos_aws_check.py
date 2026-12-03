"""Check, read-only, what aws_drain would do for one standalone firewall.

Runs the same discovery and checks as an upgrade with aws_drain, and stops there: it proves the
credentials, the network path to AWS and the describe permissions, and reports what an upgrade
would deregister. Deregistering and registering are never called, so their permissions are not
proven.
"""

from datetime import datetime, timezone

from .aws_elb import GONE, AwsError
from .panos import PanosError
from .panos_engine import PanosRunner
from .panos_models import PanosAwsCheckRequest


class PanosAwsCheckRunner(PanosRunner):
    model = PanosAwsCheckRequest

    # Nothing is changed anywhere: a failure or cancel leaves nothing to restore.
    def unsafe(self):
        return False

    def restore_service(self):
        pass

    def warnings(self):
        return bool(self.result.get("aws_check", {}).get("problems"))

    def upgrade(self):
        # StepRunner.run() calls upgrade(); this job only reads.
        self.setup()
        self.result["plan"] = self.request.plan()
        steps = [("firewall", self.firewall), ("discover", self.aws_discover), ("checks", self.checks)]
        self.result.setdefault("progress", {})["steps_total"] = len(steps)
        for key, action in steps:
            self.step(key, action)

    def firewall(self):
        r = self.request
        entry = self.panorama.device(r.serial)
        if entry is None:
            raise PanosError(r.serial + " is not managed by Panorama " + r.panorama)
        if not entry["connected"]:
            raise PanosError(r.serial + " is not connected to Panorama")
        ha = self.fw(r.serial).ha_state()
        self.result["firewall"] = {
            "serial": r.serial,
            "address": r.management_addresses.get(r.serial) or entry.get("address", ""),
            "version": entry.get("sw_version", ""),
            "ha_enabled": ha["enabled"],
        }

    def checks(self):
        drain, state = self.request.aws_drain, self.result["aws_drain"]
        problems = []
        if self.result["firewall"]["ha_enabled"]:
            problems.append("the firewall is in an HA pair: aws_drain is refused for pairs, which fail over")
        try:
            self.aws_check_expiry()
        except AwsError as exc:
            problems.append(str(exc))
        self.aws_check_capacity(problems)
        expiration = self.aws_credentials().get("expiration")
        if expiration:
            left = datetime.fromisoformat(expiration) - datetime.now(timezone.utc)
            credentials = {
                "expires_in_seconds": max(0, int(left.total_seconds())),
                "needed_seconds": drain.drain_seconds + drain.credential_margin_seconds,
            }
        else:
            credentials = {"note": "no expiration given, so an upgrade cannot check they last long enough"}
        self.result["aws_check"] = {
            "ready": not problems,
            "problems": problems,
            "credentials": credentials,
            "would_deregister": [
                {
                    "region": g["region"],
                    "target_group": g["name"],
                    "load_balancers": [b["name"] for b in g["load_balancers"]],
                    "cross_zone": g["cross_zone"],
                    "healthy_others": g["healthy_others"],
                    "targets": [
                        {"id": t["id"], "port": t["port"], "zone": t["zone"], "state": t["state"]}
                        for t in g["targets"]
                        if t["state"] not in (*GONE, "not registered")
                    ],
                }
                for g in state["target_groups"]
            ],
            "not_checked": "DeregisterTargets and RegisterTargets permissions (only an upgrade uses them)",
        }
        self.event("aws_check_completed", ready=not problems, problems=problems)
