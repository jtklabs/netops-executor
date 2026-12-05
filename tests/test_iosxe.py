import copy
import hashlib
import re
import stat

import pytest
from conftest import Clock
from fastapi.testclient import TestClient

from netops_executor.api import create_app
from netops_executor.config import Device
from netops_executor.eos_engine import compare as compare_traffic
from netops_executor.execution_models import ValidationDecision
from netops_executor.iosxe import (
    InstallRefused,
    Iosxe,
    boot_ok,
    ignores_startup,
    install_summary,
    listing,
    members,
    stack,
    uptime_seconds,
)
from netops_executor.iosxe_config import compare, normalized
from netops_executor.iosxe_engine import IosxeRunner, masked
from netops_executor.iosxe_models import (
    IosxeBatch,
    IosxeConfigPolicy,
    IosxeUpgradeRequest,
    IosxeValidationPolicy,
)
from netops_executor.network_ssh import NetworkSSH
from netops_executor.ssh import DeviceError

SOURCE, TARGET = "17.09.05", "17.12.6"
IMAGE = "cat9k_iosxe.17.12.06.SPA.bin"
CONTENT = b"catalyst image bytes"

BEFORE = """Building configuration...

Current configuration : 2400 bytes
!
! Last configuration change at 01:00:00 UTC Mon Oct 1 2026
!
version 17.9
service timestamps debug datetime msec
service password-encryption
hostname sw1
!
boot-start-marker
boot system flash:packages.conf
boot-end-marker
!
ip domain-name example.com
no ip domain-lookup
ip scp server enable
!
access-list 10 permit 10.0.0.0 0.255.255.255
access-list 10 deny any
!
ip access-list extended MGMT
 permit tcp 10.0.0.0 0.255.255.255 any eq 22
 deny ip any any
!
class-map match-any system-cpp-police-data
  description Data
policy-map system-cpp-policy
!
snmp-server community s3cret RO
!
interface GigabitEthernet1/0/1
 description uplink
 switchport mode trunk
 channel-group 1 mode active
!
interface Vlan10
 ip address 10.1.1.1 255.255.255.0
!
banner motd ^C
Authorized access only
^C
!
end
"""
# The same configuration as a newer release renders it.
AFTER = """Building configuration...

Current configuration : 2900 bytes
!
version 17.12
hostname sw1
service password-encryption
service timestamps debug datetime msec
service call-home
!
boot-start-marker
boot system flash:packages.conf
boot-end-marker
!
ip domain name example.com
no ip domain lookup
ip scp server enable
!
ip access-list standard 10
 10 permit 10.0.0.0 0.255.255.255
 20 deny any
ip access-list extended MGMT
 10 permit tcp 10.0.0.0 0.255.255.255 any eq 22
 20 deny ip any any
!
class-map match-any system-cpp-police-data
  description Data and control
class-map match-any system-cpp-police-ios-routing
  description Routing control
policy-map system-cpp-policy
!
snmp-server community s3cret RO
!
interface Vlan10
 ip address 10.1.1.1 255.255.255.0
!
interface GigabitEthernet1/0/1
 switchport mode trunk
 description uplink
 channel-group 1 mode active
!
interface AppGigabitEthernet1/0/1
!
call-home
 contact-email-addr sch-smart-licensing@cisco.com
 profile "CiscoTAC-1"
  active
banner motd ^C
Authorized access only
^C
end
"""
TRAFFIC = {
    "interfaces": {"GigabitEthernet1/0/1": "up/up", "Vlan10": "up/up", "GigabitEthernet1/0/2": "down/down"},
    "cdp": {"Gi1/0/1|core1|Te1/1/1": "present"},
    "lldp": {},
    "port_channels": {"Po1|Gi1/0/1": "bundled", "Po1|Gi2/0/1": "bundled"},
    "bgp_peers": {},
    "ospf_neighbors": {"10.0.0.2|Vlan10": "full"},
    "hsrp": {"Vl10|10": "active"},
    "routes": 40,
    "mac": 300,
    "arp": 50,
    "access_sessions": 120,
    "gaps": [],
}


class FakeSwitch:
    """The Iosxe client interface over a simulated two-member C9300 stack."""

    def __init__(self, version=SOURCE, model="C9300-48P", count=2, mode="INSTALL"):
        self.models = {str(n): model for n in range(1, count + 1)}
        self.state = {"version": version, "mode": mode, "uptime": 864000}
        self.ready = {n: "Ready" for n in self.models}
        self.summary = {"committed": {n: version + ".0.1" for n in self.models}, "pending": False}
        self.summary.update(inactive=False, abort_timer=False)
        self.running = BEFORE
        self.startup = BEFORE
        self.after_config = AFTER
        self.files = {n: {} for n in self.models}
        self.free = 10_000_000_000
        self.traffic_state = copy.deepcopy(TRAFFIC)
        self.after_reboot = {}
        self.rebooting = 0
        self.boot_polls = 2
        self.lost_member = None
        self.install_output = None
        self.copy_fails = False
        self.modified = False
        self.summary_after_refusal = None
        self.ignore_startup = "0"
        self.honor_fails = False
        self.auto_upgrade_on = True
        self.auto_upgrade_fails = False
        self.calls = []

    def check(self):
        if self.rebooting:
            self.rebooting -= 1
            if not self.rebooting:
                self.state.update(version=TARGET, mode="INSTALL", uptime=120)
                self.summary.update(committed={n: "17.12.06.0.2" for n in self.models}, pending=False)
                self.running = self.after_config
                self.traffic_state.update(copy.deepcopy(self.after_reboot))
                if self.lost_member:
                    self.ready[self.lost_member] = "Initializing"
            raise DeviceError("SSH authentication or connection failed")

    def version(self):
        self.check()
        rows = {
            n: {"model": m, "version": self.state["version"], "mode": self.state["mode"]}
            for n, m in self.models.items()
        }
        return {
            "version": self.state["version"],
            "members": rows,
            "serials": ["FOC1", "FOC2"],
            "uptime_seconds": self.state["uptime"],
        }

    def stack(self):
        self.check()
        return {
            n: {"role": "Active" if n == "1" else "Standby", "mac": "0011.2233.445" + n, "state": s}
            for n, s in self.ready.items()
        }

    def install_summary(self):
        self.check()
        return copy.deepcopy(self.summary)

    def config(self, which):
        self.check()
        return self.running if which == "running-config" else self.startup

    def unsaved(self):
        return normalized(self.running) != normalized(self.startup)

    def save(self):
        self.calls.append("write memory")
        self.startup = self.running
        self.modified = False

    def flash(self, member, name, active=False):
        self.check()
        data = self.files[member].get(name)
        return self.free, len(data) if data is not None else None

    def verify(self, name, algorithm):
        self.calls.append(f"verify {algorithm} {name}")
        return hashlib.new(algorithm, self.files["1"][name]).hexdigest()

    def upload(self, local, name, progress):
        data = local.read_bytes()
        for done in (len(data) // 2, len(data)):
            progress(done, len(data))
        self.calls.append("upload " + name)
        self.files["1"][name] = data

    def device_copy(self, url, name, timeout, progress):
        self.calls.append("copy " + url)
        if self.copy_fails:
            self.files["1"][name] = b"partial"
            raise DeviceError("switch copy of " + name + " failed")
        self.files["1"][name] = CONTENT

    def delete(self, name):
        self.calls.append("delete " + name)
        self.files["1"].pop(name)

    def remove_inactive(self, timeout, progress):
        self.calls.append("remove inactive")
        self.summary["inactive"] = False
        for files in self.files.values():
            files.clear()

    def romvar(self):
        self.check()
        return (
            "SWITCH_NUMBER=1\nSWITCH_IGNORE_STARTUP_CFG="
            + self.ignore_startup
            + "\nBOOT=flash:packages.conf;\n"
        )

    def honor_startup_config(self):
        self.calls.append("no system ignore startupconfig switch all")
        self.modified = True
        if not self.honor_fails:
            self.ignore_startup = "0"

    def auto_upgrade(self):
        self.check()
        return self.auto_upgrade_on

    def enable_auto_upgrade(self):
        self.calls.append("software auto-upgrade enable")
        self.modified = True
        self.auto_upgrade_on = not self.auto_upgrade_fails

    def copy_file(self, source, destination):
        self.calls.append(f"copy {source} {destination}")
        member, name = destination.split(":")
        member = member.removeprefix("flash").lstrip("-") or "1"
        self.files[member][name] = (
            self.running.encode() if source == "running-config" else self.files["1"][source.split(":")[1]]
        )

    def file_text(self, path):
        member, name = path.split(":")
        member = member.removeprefix("flash").lstrip("-") or "1"
        return self.files[member].get(name, b"%Error opening " + path.encode()).decode()

    def configure_boot(self):
        self.calls.append("boot")
        self.running = self.running.replace(
            "boot-start-marker\n", "boot-start-marker\nboot system flash:packages.conf\n"
        )

    def install(self, name, timeout, progress):
        self.calls.append("install " + name)
        if self.modified:
            # Newer releases refuse rather than ask, before adding anything.
            if self.summary_after_refusal:
                self.summary.update(self.summary_after_refusal)
            raise InstallRefused(
                "the installer refused to start because the switch reports unsaved configuration"
            )
        progress("install_add_activate_commit: Activating PACKAGE")
        if self.install_output:
            raise DeviceError(self.install_output)
        self.rebooting = self.boot_polls
        return "SUCCESS: install_add_activate_commit"

    def tech_support(self):
        return "show tech-support output"

    def traffic(self):
        self.check()
        return copy.deepcopy(self.traffic_state)

    def close(self):
        pass


@pytest.fixture
def image_file(settings):
    (settings.image_root / IMAGE).write_bytes(CONTENT)
    return {"name": IMAGE, "sha256": hashlib.sha256(CONTENT).hexdigest()}


def submit(store, image, device="192.0.2.41", **options):
    request = IosxeUpgradeRequest(
        device=device, target_version=TARGET, allowed_source_versions=["17.9.5"], image=image, **options
    )
    return store.submit(request.model_dump(mode="json"), "device:" + device, kind="iosxe_upgrade")


def work(settings, store, switch):
    job = store.claim("w")
    clock = Clock()
    IosxeRunner(settings, store, job, "w", ios=switch, sleep=clock.sleep, clock=clock.clock).run()
    return store.get(job["id"])


def run(settings, store, switch, image, **options):
    submit(store, image, **options)
    return work(settings, store, switch)


def test_upgrade_tolerates_release_rendering_and_saves_new_syntax(settings, store, image_file):
    switch = FakeSwitch()
    switch.startup = BEFORE.replace("hostname sw1\n", "hostname sw1-old\n")
    job = run(settings, store, switch, image_file)
    assert job["status"] == "succeeded", job["result"]
    assert switch.calls == [
        "upload " + IMAGE,
        "verify sha512 " + IMAGE,
        "write memory",
        "copy running-config flash:backup-config.txt",
        "copy flash:backup-config.txt flash-2:backup-config.txt",
        "write memory",
        "install " + IMAGE,
        "write memory",
    ]
    result = job["result"]
    comparison = result["config_comparison"]
    assert comparison["equivalent"] and not comparison["removed"]
    rules = {t["rule"] for t in comparison["tolerated"]}
    assert {"ip-domain-spelling", "acl-sequence-numbers", "smart-licensing-call-home"} <= rules
    assert {"control-plane-policy-classes", "app-hosting-interfaces", "section-order"} <= rules
    assert result["boot_verified"]["version"] == TARGET and result["rollback"] == {
        "version": SOURCE,
        "mode": "INSTALL",
    }
    assert result["post_save"] == {"saved": True} and switch.startup == AFTER
    assert {a["kind"] for a in result["artifacts"]} == {"config", "tech_support"}
    events = [e for e in store.events(job["id"], 0, 1000) if e["step"] == "progress"]
    assert any(e["data"]["kind"] == "upload" and e["data"]["percent"] == 100 for e in events)
    assert any(e["data"]["kind"] == "install" and "Activating" in e["data"]["status"] for e in events)
    assert result["progress"]["percent"] == 100 and not job["lock_held"]


def test_removed_lines_warn_with_masked_secrets_and_keep_startup(settings, store, image_file):
    switch = FakeSwitch()
    switch.after_config = AFTER.replace("snmp-server community s3cret RO\n", "").replace(
        " description uplink\n", ""
    )
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "completed_with_warnings", job["result"]
    result = job["result"]
    finding = next(f for f in result["validation_differences"] if f["category"] == "config")
    assert finding["change"] == "removed"
    assert "snmp-server community <redacted> RO" in finding["objects"]
    assert "interface GigabitEthernet1/0/1 > description uplink" in finding["objects"]
    assert "s3cret" not in str(result)
    # Saved only before the install; never after validation, so startup keeps the removed lines.
    assert result["post_save"]["saved"] is False and switch.calls[-2:] == ["write memory", "install " + IMAGE]
    private = next(a for a in result["artifacts"] if a["kind"] == "config_differences")
    path = settings.backup_root / private["path"]
    assert "- snmp-server community s3cret RO" in path.read_text()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_removed_lines_marked_critical_open_a_gate_and_accept_continues(settings, store, image_file):
    switch = FakeSwitch()
    switch.after_config = AFTER.replace("ip scp server enable\n", "")
    job = run(settings, store, switch, image_file, tech_support=False, config_policy={"removed": "critical"})
    assert job["status"] == "needs_review" and job["lock_held"]
    gate = job["validation_gates"][-1]
    assert gate["phase"] == "validate_system"
    assert "1 configuration line(s) removed" in gate["findings"]["critical"][0]
    store.decide(
        job["id"],
        ValidationDecision(
            gate_id=gate["id"],
            validation_revision=gate["revision"],
            operator="jason",
            reason="Expected in 17.12",
        ),
    )
    job = work(settings, store, switch)
    assert job["status"] == "completed_with_warnings", job["result"]
    assert switch.calls.count("install " + IMAGE) == 1


@pytest.mark.parametrize(
    "change, options, error",
    [
        (lambda s: s.state.update(mode="BUNDLE"), {}, "BUNDLE mode"),
        (lambda s: s.state.update(version="17.06.01"), {}, "outside allowed_source_versions"),
        (lambda s: s.ready.update({"2": "Provisioned"}), {}, "member 2 is Provisioned"),
        (lambda s: s.summary.update(pending=True), {}, "uncommitted changes"),
        (lambda s: s.summary.update(committed={"1": SOURCE}), {}, "committed image cannot be confirmed"),
        (lambda s: s.models.update({"2": "C9200-48P"}), {}, "one supported family"),
        (lambda s: setattr(s, "free", 1000), {"clean_old_images": False}, "insufficient flash"),
        (
            lambda s: s.summary.update(inactive=True),
            {"clean_old_images": False},
            "inactive install packages are present and clean_old_images is false",
        ),
        (lambda s: None, {"approved_models": ["C9300-24P"]}, "not approved"),
        (lambda s: setattr(s, "running", BEFORE.replace("ip scp server enable\n", "")), {}, "ip scp server"),
    ],
)
def test_failures_before_install_change_nothing(settings, store, image_file, change, options, error):
    switch = FakeSwitch()
    switch.startup = switch.running = BEFORE
    change(switch)
    switch.startup = switch.running
    job = run(settings, store, switch, image_file, tech_support=False, **options)
    assert job["status"] == "failed" and error in job["result"]["error"], job["result"]
    assert not any(c.startswith(("install", "boot")) for c in switch.calls) and not job["lock_held"]


def test_wrong_family_image_and_known_bad_paths_are_refused(settings, store, image_file):
    cat3k = {"name": "cat3k_caa-universalk9.17.12.06.SPA.bin", "sha256": image_file["sha256"]}
    job = run(settings, store, FakeSwitch(), cat3k, tech_support=False)
    assert "is not a C9300 install image" in job["result"]["error"]
    bug = {"name": "cisco9k_iosxe.17.18.03.SPA.bin", "sha256": image_file["sha256"]}
    request = IosxeUpgradeRequest(
        device="192.0.2.42", target_version="17.18.3", allowed_source_versions=["17.18.1"], image=bug
    )
    store.submit(request.model_dump(mode="json"), "device:192.0.2.42", kind="iosxe_upgrade")
    job = work(settings, store, FakeSwitch(version="17.18.01", model="C9350-48P"))
    assert "CSCwt90927" in job["result"]["error"]
    old = {"name": "cat3k_caa-universalk9.16.12.14.SPA.bin", "sha256": image_file["sha256"]}
    request = IosxeUpgradeRequest(
        device="192.0.2.43", target_version="16.12.14", allowed_source_versions=["16.6.4"], image=old
    )
    store.submit(request.model_dump(mode="json"), "device:192.0.2.43", kind="iosxe_upgrade")
    job = work(settings, store, FakeSwitch(version="16.06.04", model="WS-C3650-48PD"))
    assert "one-shot install floor" in job["result"]["error"]
    with pytest.raises(ValueError, match="filename release"):
        IosxeUpgradeRequest(
            device="192.0.2.41", target_version="17.12.5", allowed_source_versions=[SOURCE], image=image_file
        )


def test_remove_inactive_runs_before_the_copy(settings, store, image_file):
    switch = FakeSwitch()
    switch.summary["inactive"] = True
    switch.files["1"][IMAGE] = CONTENT  # Preloaded, but removal deletes unused .bin files.
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "succeeded", job["result"]
    assert switch.calls[:3] == ["remove inactive", "upload " + IMAGE, "verify sha512 " + IMAGE]


def test_preload_copies_and_verifies_only(settings, store, image_file):
    switch = FakeSwitch(mode="BUNDLE")
    job = run(settings, store, switch, image_file, stage_only=True)
    assert job["status"] == "succeeded", job["result"]
    assert switch.calls == ["upload " + IMAGE, "verify sha512 " + IMAGE]
    assert job["result"]["preloaded"] and "artifacts" not in job["result"]


def test_preload_with_stage_backups_saves_config_and_tech_support_before_the_copy(
    settings, store, image_file
):
    switch = FakeSwitch()
    job = run(settings, store, switch, image_file, stage_only=True, stage_backups=True)
    assert job["status"] == "succeeded", job["result"]
    result = job["result"]
    assert result["preloaded"] and switch.calls == ["upload " + IMAGE, "verify sha512 " + IMAGE]
    assert sorted(a["kind"] for a in result["artifacts"]) == ["config", "tech_support"]
    for item in result["artifacts"]:
        path = settings.backup_root / item["path"]
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 and item["path"].startswith("iosxe/")
    config = next(a for a in result["artifacts"] if a["kind"] == "config")
    assert (settings.backup_root / config["path"]).read_text() == BEFORE
    # GET /backup answers with the saved configuration, as it does for an upgrade.
    assert result["backup"]["name"] == config["name"] and result["backup"]["format"] == "iosxe-running-config"
    # Saved before the image copy, and no validation baseline: the upgrade takes its own.
    steps = [e["step"] for e in store.events(job["id"], 0, 1000)]
    assert steps.index("tech_support_backup_completed") < steps.index("software_upload_started")
    assert steps.index("config_backup_completed") < steps.index("software_upload_started")
    assert result["pre_validation"] == {}
    assert "backup" in IosxeUpgradeRequest.model_validate(job["request"]).device_steps()


@pytest.mark.parametrize(
    "options,kinds",
    [
        ({"tech_support": False}, ["config"]),
        ({"config_backup": False}, ["tech_support"]),
        ({"config_backup": False, "tech_support": False}, None),
    ],
)
def test_stage_backups_follow_config_backup_and_tech_support(settings, store, image_file, options, kinds):
    job = run(settings, store, FakeSwitch(), image_file, stage_only=True, stage_backups=True, **options)
    assert job["status"] == "succeeded", job["result"]
    assert sorted(a["kind"] for a in job["result"].get("artifacts", [])) == (kinds or [])


def test_stage_backups_are_saved_even_when_the_image_is_already_running(settings, store, image_file):
    switch = FakeSwitch(version=TARGET)
    job = run(settings, store, switch, image_file, stage_only=True, stage_backups=True)
    assert job["status"] == "succeeded", job["result"]
    assert switch.calls == [] and not job["result"]["upgrade_needed"]
    assert sorted(a["kind"] for a in job["result"]["artifacts"]) == ["config", "tech_support"]


def test_stage_backups_need_stage_only(image_file):
    with pytest.raises(ValueError, match="stage_backups applies only with stage_only"):
        IosxeUpgradeRequest(
            device="sw1",
            target_version=TARGET,
            allowed_source_versions=["17.9.5"],
            image=image_file,
            stage_backups=True,
        )


def test_device_copy_failure_removes_partial_file_and_pushes_over_scp(settings, store, image_file):
    switch = FakeSwitch()
    switch.copy_fails = True
    image = {**image_file, "device_url": "http://images.example.com/" + IMAGE}
    job = run(settings, store, switch, image, stage_only=True)
    assert job["status"] == "succeeded", job["result"]
    assert switch.calls[:3] == [
        "copy http://images.example.com/" + IMAGE,
        "delete " + IMAGE,
        "upload " + IMAGE,
    ]
    switch = FakeSwitch()
    job = run(
        settings,
        store,
        switch,
        {**image, "md5": hashlib.md5(CONTENT).hexdigest(), "verify": "md5"},
        stage_only=True,
    )
    assert switch.calls == ["copy http://images.example.com/" + IMAGE, "verify md5 " + IMAGE]


def test_boot_variable_is_set_to_packages_conf_before_install(settings, store, image_file):
    switch = FakeSwitch()
    switch.running = switch.startup = BEFORE.replace("boot system flash:packages.conf\n", "")
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "succeeded", job["result"]
    assert switch.calls.index("boot") < switch.calls.index("install " + IMAGE)
    assert job["result"]["boot_changed"]


def test_configuration_change_after_baseline_stops_the_install(settings, store, image_file):
    switch = FakeSwitch()
    original = switch.verify

    def verify(name, algorithm):
        switch.running += "interface Vlan99\n"
        switch.startup = switch.running
        return original(name, algorithm)

    switch.verify = verify
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "failed" and "configuration changed since precheck" in job["result"]["error"]


def test_a_config_session_that_changed_nothing_is_saved_before_the_install(settings, store, image_file):
    # Running and startup text match, but a configuration session set the switch's own flag.
    switch = FakeSwitch()
    switch.modified = True
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "succeeded", job["result"]
    install = switch.calls.index("install " + IMAGE)
    assert switch.calls[install - 1] == "write memory"
    steps = [(e["step"], e["data"].get("reason")) for e in store.events(job["id"], 0, 1000)]
    assert ("write_memory_completed", "before_install") in steps


def test_an_installer_refusal_that_changed_nothing_fails_without_recovery(settings, store, image_file):
    # save_config false: nothing saves for us, and the installer refuses to start.
    switch = FakeSwitch()
    switch.modified = True
    job = run(settings, store, switch, image_file, tech_support=False, save_config=False)
    assert job["status"] == "failed" and not job["lock_held"], job["result"]
    assert job["result"]["install"]["status"] == "refused"
    error = job["result"]["error"]
    assert "unsaved configuration" in error and "nothing was installed" in error
    assert "save the configuration and run the job again" in error
    assert switch.calls.count("install " + IMAGE) == 1 and "write memory" not in switch.calls


def test_an_installer_refusal_that_left_install_state_requires_recovery(settings, store, image_file):
    switch = FakeSwitch()
    switch.modified = True
    switch.summary_after_refusal = {"pending": True}
    job = run(settings, store, switch, image_file, tech_support=False, save_config=False)
    assert job["status"] == "recovery_required" and job["lock_held"]
    assert "inspect the switch" in job["result"]["error"]


def test_installer_failure_and_missing_member_require_recovery(settings, store, image_file):
    switch = FakeSwitch()
    switch.install_output = "install add reported a failure: FAILED: install_add_activate_commit"
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "recovery_required" and job["lock_held"]
    switch = FakeSwitch()
    switch.lost_member = "2"
    job = run(
        settings, store, switch, image_file, device="192.0.2.44", tech_support=False, reboot_timeout=300
    )
    assert job["status"] == "recovery_required"
    assert "member 2 is Initializing" in job["result"]["error"]


def test_unrestored_port_channel_member_fails_traffic_validation(settings, store, image_file):
    switch = FakeSwitch()
    switch.after_reboot = {
        "port_channels": {"Po1|Gi1/0/1": "bundled", "Po1|Gi2/0/1": "s"},
        "hsrp": {"Vl10|10": "standby"},
    }
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "needs_review"
    gate = job["validation_gates"][-1]
    assert gate["phase"] == "validate_traffic"
    assert "port_channels not restored: Po1|Gi2/0/1" in gate["findings"]["critical"]
    assert {"category": "hsrp", "change": "state changed", "objects": ["Vl10|10"]} in gate["findings"][
        "differences"
    ]


PHONE = "Gi1/0/10|SEP001122334455|0011.2233.4455:P1"
LAPTOP = "Gi1/0/10|laptop-42|aabb.ccdd.eeff"


def lldp_block(local, port, name):
    return (
        "------------------------------------------------\n"
        f"Local Intf: {local}\nChassis id: {port.split(':')[0]}\nPort id: {port}\n"
        f"System Name: {name}\n\n"
    )


def test_every_neighbor_on_a_port_is_kept_in_any_order():
    phone = lldp_block("Gi1/0/10", "0011.2233.4455:P1", "SEP001122334455")
    laptop = lldp_block("Gi1/0/10", "aabb.ccdd.eeff", "laptop-42")
    shell = Shell({"show lldp neighbors detail": phone + laptop + "\nTotal entries displayed: 2\n"})
    ios = Iosxe(None, None, None, None, None, ssh=shell)
    before = ios.traffic()["lldp"]
    assert before == {PHONE: "present", LAPTOP: "present"}
    shell.outputs["show lldp neighbors detail"] = laptop + phone
    assert ios.traffic()["lldp"] == before


def test_two_neighbors_on_one_port_restore_in_any_order_and_each_is_checked(settings, store, image_file):
    switch = FakeSwitch()
    switch.traffic_state["lldp"] = {PHONE: "present", LAPTOP: "present"}
    # The switch lists them the other way round after the reload: still restored.
    switch.after_reboot = {"lldp": {LAPTOP: "present", PHONE: "present"}}
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "succeeded", job["result"]
    assert not job["result"]["validation_differences"]

    # The phone does not come back while the laptop does: the phone is reported, not hidden.
    switch = FakeSwitch()
    switch.traffic_state["lldp"] = {PHONE: "present", LAPTOP: "present"}
    switch.after_reboot = {
        "lldp": {LAPTOP: "present", "Gi1/0/11|SEP0099887766AA|0099.8877.66aa:P1": "present"}
    }
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "needs_review"
    findings = job["validation_gates"][-1]["findings"]
    # One of two is 50%, below the default 90%.
    assert findings["critical"] == ["lldp restored 50% (1 of 2), below 90%; not restored: " + PHONE]
    # A neighbor that was not there before is a difference, never a failure.
    assert {
        "category": "lldp",
        "change": "state changed",
        "objects": ["Gi1/0/11|SEP0099887766AA|0099.8877.66aa:P1"],
    } in findings["differences"]


def test_a_baseline_saved_with_one_neighbor_per_port_still_compares():
    # A job waiting on a gate across an executor upgrade holds the old baseline format.
    old = {"interfaces": {}, "cdp": {"Gi1/0/1": "core1|Te1/1/1"}, "gaps": []}
    policy = IosxeValidationPolicy()
    same = {"interfaces": {}, "cdp": {"Gi1/0/1|core1|Te1/1/1": "present"}, "gaps": []}
    assert compare_traffic(old, same, policy) == ([], [], {})
    gone = {"interfaces": {}, "cdp": {"Gi1/0/2|core2|Te1/1/1": "present"}, "gaps": []}
    critical, _, _ = compare_traffic(old, gone, policy)
    assert critical == ["cdp not restored: Gi1/0/1"]


NEIGHBORS = {f"Gi1/0/{n}|edge{n}|Gi0/1": "present" for n in range(1, 21)}


def test_one_lldp_neighbor_of_twenty_missing_is_a_warning_listed_in_the_report(settings, store, image_file):
    from netops_executor.notify import attention

    switch = FakeSwitch()
    switch.traffic_state["lldp"] = dict(NEIGHBORS)
    switch.after_reboot = {"lldp": {k: v for k, v in NEIGHBORS.items() if not k.startswith("Gi1/0/7|")}}
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "completed_with_warnings", job["result"]
    report = job["result"]["validation_report"]
    assert report["not_restored"] == [
        {
            "category": "lldp",
            "objects": [{"object": "Gi1/0/7|edge7|Gi0/1", "before": "present", "after": "missing"}],
            "truncated": 0,
            "lost": 1,
            "restorable": 20,
            "restored_percent": 95.0,
            "minimum_percent": 90,
            "outcome": "warning",
        }
    ]
    assert {c["category"] for c in report["counts"]} == {"routes", "mac", "arp", "access_sessions"}
    assert report["config"]["equivalent"] and report["accepted"] == [] and report["not_compared"] == []
    assert "Lldp: Gi1/0/7|edge7|Gi0/1 not restored" in attention(job)


def test_below_the_tolerance_fails_with_the_percent_and_the_objects(settings, store, image_file):
    switch = FakeSwitch()
    switch.after_reboot = {"interfaces": {**TRAFFIC["interfaces"], "Vlan10": "down/down"}}
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "needs_review"
    critical = job["validation_gates"][-1]["findings"]["critical"]
    assert "interfaces restored 50% (1 of 2), below 90%; not restored: Vlan10" in critical
    (entry,) = job["result"]["validation_report"]["not_restored"]
    assert entry["outcome"] == "critical" and entry["objects"][0]["after"] == "down/down"


def test_a_null_tolerance_requires_every_neighbor_and_sessions_default_to_ninety_percent():
    before = {"lldp": dict(NEIGHBORS), "gaps": []}
    after = {"lldp": dict(list(NEIGHBORS.items())[1:]), "gaps": []}
    tolerances = {"lldp": "min_lldp_percent"}
    assert compare_traffic(before, after, IosxeValidationPolicy(), tolerances=tolerances)[0] == []
    strict = IosxeValidationPolicy(min_lldp_percent=None)
    critical, _, _ = compare_traffic(before, after, strict, tolerances=tolerances)
    assert critical == ["lldp not restored: Gi1/0/1|edge1|Gi0/1"]
    counts = {"access_sessions": "min_access_session_percent"}
    sessions = {"access_sessions": 120, "gaps": []}
    policy = IosxeValidationPolicy()
    assert compare_traffic(sessions, {"access_sessions": 108, "gaps": []}, policy, counts=counts)[0] == []
    critical, _, _ = compare_traffic(sessions, {"access_sessions": 100, "gaps": []}, policy, counts=counts)
    assert critical == ["access_sessions count 100 is below 90% of 120"]


def test_running_config_is_copied_to_every_members_flash_and_verified(settings, store, image_file):
    switch = FakeSwitch()
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "succeeded", job["result"]
    for member in ("1", "2"):
        assert normalized(switch.files[member]["backup-config.txt"].decode()) == normalized(BEFORE)
    assert job["result"]["flash_config_backup"] == {
        "file": "backup-config.txt",
        "members": ["1", "2"],
        "restore": "configure replace flash:backup-config.txt",
    }
    # The copy is taken after the pre-install checks and before the install.
    assert switch.calls.index("copy running-config flash:backup-config.txt") < switch.calls.index(
        "install " + IMAGE
    )
    switch = FakeSwitch()
    job = run(settings, store, switch, image_file, device="192.0.2.45", flash_config_backup=None)
    assert job["status"] == "succeeded" and not any(c.startswith("copy running") for c in switch.calls)


def test_a_flash_copy_that_does_not_match_stops_before_the_install(settings, store, image_file):
    switch = FakeSwitch()
    switch.file_text = lambda path: "hostname truncated\n"
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "failed" and "does not match the running configuration" in job["result"]["error"]
    assert not any(c.startswith("install") for c in switch.calls)


@pytest.mark.parametrize("name", ["packages.conf", "x.bin", "../backup.txt", "flash:backup.txt"])
def test_the_flash_backup_name_is_a_plain_txt_or_cfg_file(name, image_file):
    with pytest.raises(ValueError):
        IosxeUpgradeRequest(
            device="sw1",
            target_version=TARGET,
            allowed_source_versions=["17.9.5"],
            image=image_file,
            flash_config_backup=name,
        )


def test_ignore_startup_config_is_cleared_saved_and_confirmed_before_the_install(settings, store, image_file):
    switch = FakeSwitch()
    switch.ignore_startup = "1"
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "succeeded", job["result"]
    calls = switch.calls
    honor = calls.index("no system ignore startupconfig switch all")
    # Saved right after the change, and the installer later sees a saved configuration.
    assert calls[honor + 1] == "write memory" and honor < calls.index("install " + IMAGE)
    assert job["result"]["startup_config"] == {"ignored": False, "cleared": True}
    assert switch.ignore_startup == "0"


def test_ignore_startup_config_that_will_not_clear_stops_before_the_install(settings, store, image_file):
    switch = FakeSwitch()
    switch.ignore_startup = "1"
    switch.honor_fails = True
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "failed"
    assert "SWITCH_IGNORE_STARTUP_CFG is still set" in job["result"]["error"]
    assert not any(c.startswith("install") for c in switch.calls)


def test_a_preload_reports_ignore_startup_config_without_changing_it(settings, store, image_file):
    switch = FakeSwitch()
    switch.ignore_startup = "1"
    job = run(settings, store, switch, image_file, stage_only=True)
    assert job["status"] == "completed_with_warnings", job["result"]
    assert "SWITCH_IGNORE_STARTUP_CFG is set" in job["result"]["warnings"][0]
    assert switch.ignore_startup == "1" and "no system ignore startupconfig switch all" not in switch.calls


def test_stack_auto_upgrade_is_turned_on_saved_and_confirmed_before_the_install(settings, store, image_file):
    switch = FakeSwitch()
    switch.auto_upgrade_on = False
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "succeeded", job["result"]
    calls = switch.calls
    enable = calls.index("software auto-upgrade enable")
    assert calls[enable + 1] == "write memory"
    # On before the flash copy, so a restore keeps it, and before the install.
    assert (
        enable < calls.index("copy running-config flash:backup-config.txt") < calls.index("install " + IMAGE)
    )
    assert job["result"]["stack_auto_upgrade"] == {"enabled": True, "changed": True}

    switch = FakeSwitch()
    job = run(settings, store, switch, image_file, device="192.0.2.46", tech_support=False)
    assert "software auto-upgrade enable" not in switch.calls
    assert job["result"]["stack_auto_upgrade"] == {"enabled": True}


def test_stack_auto_upgrade_that_stays_off_stops_before_the_install(settings, store, image_file):
    switch = FakeSwitch()
    switch.auto_upgrade_on = False
    switch.auto_upgrade_fails = True
    job = run(settings, store, switch, image_file, tech_support=False)
    assert job["status"] == "failed" and "auto-upgrade is still off" in job["result"]["error"]
    assert not any(c.startswith("install") for c in switch.calls)


def test_stack_auto_upgrade_can_be_left_alone_and_a_preload_only_reports_it(settings, store, image_file):
    switch = FakeSwitch()
    switch.auto_upgrade_on = False
    job = run(settings, store, switch, image_file, tech_support=False, stack_auto_upgrade=False)
    assert job["status"] == "succeeded" and "software auto-upgrade enable" not in switch.calls
    assert "stack_auto_upgrade" not in job["result"]
    switch = FakeSwitch()
    switch.auto_upgrade_on = False
    job = run(settings, store, switch, image_file, device="192.0.2.47", stage_only=True)
    assert job["status"] == "completed_with_warnings"
    assert "Stack auto-upgrade is off" in job["result"]["warnings"][0]
    assert "software auto-upgrade enable" not in switch.calls


@pytest.mark.parametrize(
    "output,enabled",
    [
        ("software auto-upgrade enable\n", True),
        (" software auto-upgrade enable\n", True),
        ("no software auto-upgrade enable\n", False),
        ("", False),
    ],
)
def test_auto_upgrade_reads_the_effective_setting(output, enabled):
    shell = Shell({"show running-config all | include auto-upgrade": output})
    assert Iosxe(None, None, None, None, None, ssh=shell).auto_upgrade() is enabled


class ModalShell:
    """Accepts the command in one mode only."""

    def __init__(self, accepts):
        self.accepts, self.sent = accepts, []

    def close(self):
        pass

    def execute(self, command, timeout=120, mode="exec", enable=False):
        self.sent.append((mode, command))
        return {"stdout": "", "cli_error": mode != self.accepts, "exit_code": None}


@pytest.mark.parametrize("accepts", ["config", "exec"])
def test_ignore_startup_is_cleared_in_configuration_mode_or_else_at_the_exec_prompt(accepts):
    shell = ModalShell(accepts)
    assert Iosxe(None, None, None, None, None, ssh=shell).honor_startup_config() == accepts
    assert shell.sent[0] == ("config", "no system ignore startupconfig switch all")
    shell = ModalShell("neither")
    with pytest.raises(DeviceError, match="rejected in configuration and exec mode"):
        Iosxe(None, None, None, None, None, ssh=shell).honor_startup_config()


def test_romvar_parsing():
    assert not ignores_startup("SWITCH_NUMBER=1\nBOOT=flash:packages.conf;\n")
    assert not ignores_startup("SWITCH_IGNORE_STARTUP_CFG = 0\n")
    assert not ignores_startup("SWITCH_IGNORE_STARTUP_CFG=\n")
    assert ignores_startup("ROMMON variables:\nSWITCH_IGNORE_STARTUP_CFG=1\n")
    shell = Shell({"show romvar": "ROMMON variables:\nSWITCH_NUMBER = 1\nSWITCH_IGNORE_STARTUP_CFG = 1\n"})
    assert ignores_startup(Iosxe(None, None, None, None, None, ssh=shell).romvar())
    shell = Shell({"show romvar": "nothing useful"})
    with pytest.raises(DeviceError, match="no ROMMON variables"):
        Iosxe(None, None, None, None, None, ssh=shell).romvar()


@pytest.mark.parametrize("seconds,ok", [(14400, True), (14401, False)])
def test_reboot_timeout_allows_four_hours_for_large_stacks(seconds, ok, image_file):
    request = dict(device="sw1", target_version=TARGET, allowed_source_versions=["17.9.5"], image=image_file)
    if ok:
        assert IosxeUpgradeRequest(**request, reboot_timeout=seconds).reboot_timeout == seconds
    else:
        with pytest.raises(ValueError):
            IosxeUpgradeRequest(**request, reboot_timeout=seconds)


def test_config_comparison_rules():
    assert compare(BEFORE, AFTER)["equivalent"]
    strict = compare(BEFORE, AFTER, IosxeConfigPolicy(builtin_rules=False))
    assert not strict["equivalent"] and "ip domain-name example.com" in strict["removed"]
    # Order still matters inside access lists and policy maps.
    swapped = AFTER.replace(
        " 10 permit tcp 10.0.0.0 0.255.255.255 any eq 22\n 20 deny ip any any\n",
        " 10 deny ip any any\n 20 permit tcp 10.0.0.0 0.255.255.255 any eq 22\n",
    )
    result = compare(BEFORE, swapped)
    assert not result["equivalent"]
    assert "ip access-list extended MGMT > deny ip any any" in result["added"] + result["removed"]
    site = AFTER.replace("snmp-server community s3cret RO", "snmp-server community s3cret ro")
    assert not compare(BEFORE, site)["equivalent"]
    policy = IosxeConfigPolicy(
        rewrite=[
            {"name": "community-case", "line": r"^(snmp-server community \S+) ro$", "replace": r"\1 RO"}
        ],
        ignore=[{"line": "^description ", "parent": "^interface "}],
    )
    result = compare(BEFORE, site.replace(" description uplink\n", ""), policy)
    assert result["equivalent"]
    assert {"community-case", "ignore:^description "} <= {t["rule"] for t in result["tolerated"]}
    # Numbered list lines split by other lines are still one list.
    split = BEFORE.replace("access-list 10 deny any\n", "logging buffered 64000\naccess-list 10 deny any\n")
    assert compare(BEFORE.replace("end\n", "logging buffered 64000\nend\n"), split)["equivalent"]
    with pytest.raises(ValueError):
        IosxeConfigPolicy(ignore=[{"line": "("}])
    certificate = (
        "hostname a\ncrypto pki certificate chain TP\n certificate self-signed 01 nvram:IOS-Self-Sig#1.cer\n"
    )
    assert normalized(certificate) == normalized(
        "hostname a\ncrypto pki certificate chain TP\n certificate self-signed 01\n  3082 0101\n  \tquit\n"
    )
    assert (
        masked("username admin privilege 15 secret 9 $9$abc")
        == "username admin privilege 15 secret 9 <redacted>"
    )


class Shell:
    def __init__(self, outputs):
        self.outputs = outputs

    def execute(self, command, timeout=120, **kwargs):
        text = self.outputs[command]
        return {"stdout": text, "cli_error": text.startswith("% Invalid"), "exit_code": None}

    def close(self):
        pass


def test_client_parses_ios_xe_tables():
    version = """Cisco IOS XE Software, Version 17.09.05
sw1 uptime is 1 week, 2 days, 3 hours, 4 minutes
System Serial Number               : FOC1111A1AA

Switch Ports Model              SW Version        SW Image              Mode
------ ----- -----              ----------        ----------            ----
*    1 65    C9300-48P          17.09.05          CAT9K_IOSXE           INSTALL
     2 65    C9300-48P          17.09.05          CAT9K_IOSXE           INSTALL

Switch 02
System Serial Number               : FOC2222B2BB
"""
    shell = Shell(
        {
            "show version": version,
            "show switch": "Switch/Stack Mac Address : 0011.2233.4455 - Local Mac Address\n"
            "                                             H/W   Current\n"
            "Switch#   Role    Mac Address     Priority Version  State\n"
            "-------------------------------------------------------------\n"
            "*1       Active   0011.2233.4455     15     V02     Ready\n"
            " 2       Standby  0011.2233.4466     14     V02     Ready\n",
            "show install summary": "[ Switch 1 2 ] Installed Package(s) Information:\n"
            "State (St): I - Inactive, U - Activated & Uncommitted,\n"
            "Type  St   Filename/Version\n"
            "IMG   C    17.09.05.0.6197\n"
            "IMG   I    17.06.04.0.5\n"
            "Auto abort timer: inactive\n",
            "dir flash-1:": "Directory of flash-1:/\n\n  1234  -rw-   1234567890  Oct 1 2026 10:00:00 +00:00  "
            + IMAGE
            + "\n\n11353194496 bytes total (8123456789 bytes free)\n",
            "dir flash:": "Directory of flash:/\n\n11353194496 bytes total (7000000000 bytes free)\n",
            f"verify /sha512 flash:{IMAGE}": "......Done!\nverify /sha512 (flash:"
            + IMAGE
            + ") = "
            + "ab" * 64,
            "write memory": "Building configuration...\n[OK]",
            "show running-config": BEFORE,
            "show startup-config": BEFORE.replace(
                "Current configuration : 2400 bytes", "Using 2400 out of 2097152 bytes"
            ),
            "show ip interface brief": "Interface              IP-Address      OK? Method Status                Protocol\n"
            "Vlan10                 10.1.1.1        YES NVRAM  up                    up\n"
            "GigabitEthernet1/0/2   unassigned      YES unset  administratively down down\n",
            "show cdp neighbors detail": "-------------------------\nDevice ID: core1.example.com\n"
            "Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): TenGigabitEthernet1/1/1\n",
            "show lldp neighbors detail": "------------------------------------------------\n"
            "Local Intf: Gi1/0/3\nChassis id: 0011.2233.4477\nPort id: Gi0/1\nSystem Name: ap1\n",
            "show etherchannel summary": "Number of channel-groups in use: 1\nGroup  Port-channel  Protocol    Ports\n"
            "------+-------------+-----------+-----------------------------------------------\n"
            "1      Po1(SU)         LACP        Gi1/0/1(P)  Gi2/0/1(P)\n"
            "                                 Gi1/0/2(s)\n",
            "show bgp all summary": "For address family: IPv4 Unicast\nBGP router identifier 10.255.0.1, local AS number 65001\n"
            "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
            "10.0.0.1        4        65000    1234    1240       45    0    0 1w2d          120\n"
            "10.0.0.3        4        65000       0       0        1    0    0 never    Idle (Admin)\n",
            "show ip ospf neighbor": "Neighbor ID     Pri   State           Dead Time   Address         Interface\n"
            "10.0.0.2          1   FULL/DR         00:00:33    10.1.1.2        Vlan10\n"
            "10.0.0.4          0   FULL/  -        00:00:35    10.1.2.2        GigabitEthernet1/0/48\n",
            "show standby brief": "                     P indicates configured to preempt.\n"
            "Interface   Grp  Pri P State   Active          Standby         Virtual IP\n"
            "Vl10        10   110 P Active  local           10.1.1.3        10.1.1.254\n",
            "show ip route summary": "Route Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)\nTotal           3           25          0           2000        8000\n",
            "show vrf": "  Name                             Default RD            Protocols   Interfaces\n"
            "  Mgmt-vrf                         <not set>             ipv4,ipv6   Gi0/0\n",
            "show ip route vrf Mgmt-vrf summary": "Total           1           2           0           100         400\n",
            "show mac address-table dynamic": "  10    0011.2233.4401    DYNAMIC     Gi1/0/3\n  10    0011.2233.4402    DYNAMIC     Gi1/0/4\n",
            "show ip arp summary": "12 IP ARP entries, with 0 of them incomplete\n",
            "show access-session": "% Invalid input detected at '^' marker.",
        }
    )
    ios = Iosxe(None, None, None, None, None, ssh=shell)
    info = ios.version()
    assert info["version"] == "17.09.05" and info["serials"] == ["FOC1111A1AA", "FOC2222B2BB"]
    assert info["members"]["2"] == {"model": "C9300-48P", "version": "17.09.05", "mode": "INSTALL"}
    assert info["uptime_seconds"] == 7 * 86400 + 2 * 86400 + 3 * 3600 + 4 * 60
    assert ios.stack()["1"]["role"] == "Active"
    summary = ios.install_summary()
    assert summary["committed"] == {"1": "17.09.05.0.6197", "2": "17.09.05.0.6197"} and summary["inactive"]
    assert not summary["pending"] and not summary["abort_timer"]
    assert ios.flash("1", IMAGE) == (8123456789, 1234567890) and ios.flash("1", "other.bin")[1] is None
    # The active member is read as flash:, so a standalone switch without flash-1: works.
    assert ios.flash("1", IMAGE, active=True) == (7000000000, None)
    assert ios.verify(IMAGE, "sha512") == "ab" * 64
    assert ios.unsaved() is False and boot_ok(ios.config("running-config"))
    ios.save()
    traffic = ios.traffic()
    assert traffic["interfaces"] == {"Vlan10": "up/up", "GigabitEthernet1/0/2": "administratively down/down"}
    assert traffic["cdp"] == {"GigabitEthernet1/0/1|core1.example.com|TenGigabitEthernet1/1/1": "present"}
    assert traffic["lldp"] == {"Gi1/0/3|ap1|Gi0/1": "present"}
    assert traffic["port_channels"] == {
        "Po1|Gi1/0/1": "bundled",
        "Po1|Gi2/0/1": "bundled",
        "Po1|Gi1/0/2": "s",
    }
    assert traffic["bgp_peers"] == {
        "IPv4 Unicast|10.0.0.1": "established",
        "IPv4 Unicast|10.0.0.3": "idle (admin)",
    }
    assert traffic["ospf_neighbors"] == {"10.0.0.2|Vlan10": "full", "10.0.0.4|GigabitEthernet1/0/48": "full"}
    assert traffic["hsrp"] == {"Vl10|10": "active"} and traffic["routes"] == 31
    assert traffic["mac"] == 2 and traffic["arp"] == 12 and traffic["gaps"] == ["access_sessions"]
    with pytest.raises(DeviceError):
        members("Switch Ports Model\n*    1 65    C9300-48P          17.09.05          CAT9K_IOSXE\n")
    with pytest.raises(DeviceError):
        stack("nothing")
    with pytest.raises(DeviceError):
        listing("no free space", IMAGE)
    assert install_summary("IMG U 17.12.06.0.1\nAuto abort timer: active, time before rollback - 6:00:00")[
        "pending"
    ]
    assert uptime_seconds("no uptime") is None


class Channel:
    closed = False


class Transport:
    def __init__(self):
        self.active = True

    def is_active(self):
        return self.active


class Client:
    def __init__(self):
        self.transport = Transport()

    def get_transport(self):
        return self.transport


class Driver:
    RETURN = "\n"

    def __init__(self, chunks, client=None):
        self.chunks, self.written, self.client = list(chunks), [], client
        self.remote_conn = Channel()

    def enable(self):
        pass

    def exit_config_mode(self):
        pass

    def find_prompt(self):
        return "sw1#"

    def write_channel(self, value):
        self.written.append(value)

    def read_channel(self):
        if not self.chunks:
            self.client.transport.active = False
            return ""
        return self.chunks.pop(0)

    def disconnect(self):
        pass


class Redactor:
    def redact(self, text):
        return text


def test_a_standalone_switch_with_a_provisioned_member_reads_as_one_member():
    # `switch 2 provision c9300-48uxm` on a switch that is not stacked.
    shell = Shell(
        {
            "show switch": "Switch/Stack Mac Address : a0b4.3922.1180 - Local Mac Address\n"
            "                                             H/W   Current\n"
            "Switch#   Role    Mac Address     Priority Version  State\n"
            "-------------------------------------------------------------\n"
            "*1       Active   a0b4.3922.1180     15     V01     Ready\n"
            " 2       Member   0000.0000.0000     0      V00     Provisioned\n"
        }
    )
    ios = Iosxe(None, None, None, None, None, ssh=shell)
    assert ios.stack() == {"1": {"role": "Active", "mac": "a0b4.3922.1180", "state": "Ready"}}


def session(chunks):
    ssh = object.__new__(NetworkSSH)
    ssh.client = Client()
    ssh.driver = Driver(chunks, ssh.client)
    ssh.guard, ssh.selector, ssh.operation_deadline, ssh.output_bytes = (lambda: None), Redactor(), None, 0
    ssh.close = lambda: None
    return ssh


def test_dialogue_answers_known_prompts_and_tolerates_the_reload():
    ssh = session(
        [
            "install add file flash:x.bin activate commit\ninstall_add_activate_commit: START\n",
            "This operation may require a reload of the system. Do you want to proceed? [y/n]",
            "\nReloading\n",
        ]
    )
    ios = Iosxe(None, None, None, None, None, ssh=ssh)
    lines = []
    assert "Reloading" in ios.install("x.bin", 60, lines.append)
    assert ssh.driver.written == ["install add file flash:x.bin activate commit\n", "y\n"]
    assert lines[-1] == "Reloading"
    ssh = session(
        [
            "copy http://x/a.bin flash:a.bin\n",
            "Destination filename [a.bin]? ",
            "\n!!!!\n1000 bytes copied in 2.0 secs\nsw1#",
        ]
    )
    Iosxe(None, None, None, None, None, ssh=ssh).device_copy("http://x/a.bin", "a.bin", 60, lambda line: None)
    assert ssh.driver.written[-1] == "\n"
    ssh = session(["install remove inactive\n", "Delete running config? [confirm]"])
    with pytest.raises(DeviceError, match="unrecognized prompt"):
        Iosxe(None, None, None, None, None, ssh=ssh).remove_inactive(60, lambda line: None)
    ssh = session(
        [
            "install add file flash:x.bin activate commit\nFAILED: install_add_activate_commit : bad image\nsw1#"
        ]
    )
    with pytest.raises(DeviceError, match="reported a failure"):
        Iosxe(None, None, None, None, None, ssh=ssh).install("x.bin", 60, lambda line: None)
    ssh = session(
        [
            "install add file flash:x.bin activate commit\n"
            "install_add_activate_commit: START Sat Dec 05 02:20:54 UTC 2026\n"
            "install_add_activate_commit: Adding PACKAGE\n"
            " [1] Switch 1 FAILED: System configuration has been modified. "
            "Please save configuration and resubmit command.\n"
            "FAILED: install_add_activate_commit /mnt/sd3/user/x.bin Sat Dec 05 02:20:54 UTC 2026\nsw1#"
        ]
    )
    with pytest.raises(InstallRefused, match="unsaved configuration"):
        Iosxe(None, None, None, None, None, ssh=ssh).install("x.bin", 60, lambda line: None)


def test_api_plans_queues_batches_and_compares(settings, store):
    settings.devices["eos1"] = Device(id="eos1", host="192.0.2.90", device_type="arista_eos")
    client = TestClient(create_app(settings), headers={"Authorization": "Bearer " + settings.token})
    image = {"name": IMAGE, "sha256": "0" * 64}
    defaults = {"target_version": TARGET, "allowed_source_versions": [SOURCE], "image": image}
    body = {
        "name": "Change790",
        "defaults": defaults,
        "overrides": {"192.0.2.41": {"peers": ["192.0.2.42"]}},
        "waves": [
            {"wave": 1, "devices": ["192.0.2.41"]},
            {"wave": 2, "upgrade_at_a_time": 10, "devices": ["192.0.2.42", "192.0.2.43"]},
        ],
    }
    response = client.post("/api/v1/iosxe/upgrade-batches", json=body)
    assert response.status_code == 202, response.text
    batch = response.json()
    assert batch["kind"] == "iosxe_upgrade" and batch["device_count"] == 3
    steps = client.post("/api/v1/iosxe/plan", json={**defaults, "device": "192.0.2.41"}).json()["steps"]
    assert steps[-2:] == ["write_memory_after_validation", "stabilization_wait"]
    assert "install_add_activate_commit" in steps
    assert client.post("/api/v1/iosxe/jobs", json={**defaults, "device": "eos1"}).status_code == 422
    single = client.post("/api/v1/iosxe/jobs", json={**defaults, "device": "192.0.2.41", "queue": "priority"})
    assert (single.json()["kind"], single.json()["queue"]) == ("iosxe_upgrade", "priority")
    assert {j["queue"] for j in batch["jobs"]} == {"upgrade"}
    compared = client.post("/api/v1/iosxe/config-compare", json={"before": BEFORE, "after": AFTER}).json()
    assert compared["equivalent"] and compared["tolerated"]
    with pytest.raises(ValueError):
        IosxeBatch.model_validate({**body, "overrides": {"192.0.2.99": {}}})


def test_console_and_docs_work_behind_a_path_prefix(settings, store):
    settings.root_path = "/netops-executor"
    client = TestClient(create_app(settings))
    docs = client.get("/docs").text
    assert "/netops-executor/openapi.json" in docs
    for path in ("/", "/netops-executor/"):
        page = client.get(path)
        assert page.status_code == 200 and "Content-Security-Policy" in page.headers
        assert 'src="static/app.js"' in page.text and 'href="/' not in page.text
    for path in ("/static/app.js", "/netops-executor/static/app.js"):
        script = client.get(path)
        assert script.status_code == 200 and not re.search(r"fetch\(\"/", script.text)
    auth = {"Authorization": "Bearer " + settings.token}
    body = {
        "name": "Proxy",
        "defaults": {
            "target_version": TARGET,
            "allowed_source_versions": [SOURCE],
            "image": {"name": IMAGE, "sha256": "0" * 64},
        },
        "waves": [{"wave": 1, "devices": ["192.0.2.41"]}],
    }
    batch = client.post("/api/v1/iosxe/upgrade-batches", json=body, headers=auth).json()
    assert batch["status_url"].startswith("/netops-executor/api/v1/upgrade-batches/")
    assert client.get(batch["status_url"], headers=auth).status_code == 200
