"""aws_drain: take a firewall out of its Amazon load balancers for the upgrade, then bring it back."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from conftest import Clock
from fastapi.testclient import TestClient
from test_panos import TARGET, FakeFirewall, decide, pair, work
from test_panos import panorama as panorama_fixture

from netops_executor.api import create_app
from netops_executor.credentials import Vault
from netops_executor.panos_models import PanosUpgradeRequest
from netops_executor.store import Conflict

panorama = panorama_fixture
SERIAL = "0079510001"
REGION = "us-east-1"
ACCOUNT = "111122223333"
VPC, OTHER_VPC = "vpc-0a1b2c3d", "vpc-0d4c3b2a"
INSTANCE, PEER = "i-0123456789abcdef0", "i-0fedcba987654321f"
SECRET, TOKEN = "example-secret-access-key-do-not-store", "example-session-token-do-not-store"
CREDENTIALS = {"access_key_id": "ASIAEXAMPLEKEY000001", "secret_access_key": SECRET, "session_token": TOKEN}


def arn(kind, name, suffix):
    return f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:{kind}/{name}/{suffix:016x}"


GWLB_GROUP = arn("targetgroup", "fw-gwlb", 1)
NLB_GROUP = arn("targetgroup", "fw-nlb-ip", 2)
ELSEWHERE = arn("targetgroup", "other-vpc", 3)
GWLB = arn("loadbalancer", "gwy/fw-gwlb", 0xA1)
NLB = arn("loadbalancer", "net/fw-nlb", 0xA2)
APP = arn("loadbalancer", "app/other-alb", 0xA3)


class FakeRegion:
    def __init__(self, aws, region):
        self.aws, self.region = aws, region

    def identity(self):
        return {"account": ACCOUNT, "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/netops-drain/job"}

    def interfaces(self, addresses=(), instance_ids=(), vpc_ids=()):
        return [
            dict(e)
            for e in self.aws.enis
            if (set(e["addresses"]) & set(addresses) or e["instance_id"] in instance_ids)
            and (not vpc_ids or e["vpc"] in vpc_ids)
        ]

    def instance_zones(self, instance_ids):
        return {i: self.aws.zones[i] for i in instance_ids if i in self.aws.zones}

    def target_groups(self, arns=()):
        return [
            {
                "arn": a,
                "name": g["name"],
                "type": g["type"],
                "protocol": "TCP",
                "port": 443,
                "vpc": g["vpc"],
                "load_balancers": [
                    {
                        "arn": b,
                        "name": b.split("/")[2],
                        "type": {"gwy": "gateway", "net": "network"}.get(b.split("/")[1], "application"),
                    }
                    for b in g["balancers"]
                ],
            }
            for a, g in self.aws.groups.items()
            if not arns or a in arns
        ]

    def health(self, group_arn):
        self.aws.health_reads += 1
        group = self.aws.groups[group_arn]
        result = []
        for (target, port), t in group["targets"].items():
            if t["state"] == "initial":
                if t["polls"] <= 0 and (target, port) not in self.aws.stay_unhealthy:
                    t["state"] = "healthy"
                t["polls"] -= 1
            zone = t["zone"] if group["type"] == "ip" else None
            result.append({"id": target, "port": port, "zone": zone, "state": t["state"], "reason": None})
        return result

    def group_attributes(self, group_arn):
        g = self.aws.groups[group_arn]
        return {
            "deregistration_delay.timeout_seconds": "300",
            "load_balancing.cross_zone.enabled": g["cross_zone"],
        }

    def balancer_attributes(self, balancer_arn):
        return {"load_balancing.cross_zone.enabled": self.aws.balancer_cross_zone}

    def change(self, action, group_arn, targets):
        group = self.aws.groups[group_arn]
        for item in targets:
            # RegisterTargets refuses a zone for an instance target.
            assert group["type"] == "ip" or "AvailabilityZone" not in item
        ids = sorted(t["Id"] for t in targets)
        self.aws.writes.append((action, group["name"], ids))
        self.aws.log.append(("aws", action + " " + group["name"]))
        return [group["targets"][(t["Id"], t.get("Port"))] for t in targets]

    def deregister(self, group_arn, targets):
        for t in self.change("deregister", group_arn, targets):
            t["state"] = "draining"

    def register(self, group_arn, targets):
        for t in self.change("register", group_arn, targets):
            t["state"], t["polls"] = "initial", self.aws.healthy_after


class FakeAws:
    """Target groups, network interfaces and instances of one account; called like aws_elb.Aws."""

    def __init__(self, log):
        self.log, self.writes, self.credentials = log, [], []
        self.groups, self.enis, self.zones = {}, [], {}
        self.balancer_cross_zone = "false"
        self.healthy_after = 2  # health reads after a register before the target is healthy
        self.stay_unhealthy = set()
        self.health_reads = 0

    def __call__(self, credentials, region):
        self.credentials.append(dict(credentials))
        return FakeRegion(self, region)

    def group(self, group_arn, kind, vpc, balancers, targets, cross_zone="use_load_balancer_configuration"):
        self.groups[group_arn] = {
            "name": group_arn.split("/")[1],
            "type": kind,
            "vpc": vpc,
            "balancers": balancers,
            "cross_zone": cross_zone,
            "targets": {(i, p): {"zone": z, "state": s, "polls": 0} for i, p, z, s in targets},
        }

    def instance(self, instance, zone, vpc, *addresses):
        self.zones[instance] = zone
        for n, address in enumerate(addresses):
            self.enis.append(
                {
                    "id": f"eni-{instance[2:10]}{n:08x}",
                    "instance_id": instance,
                    "zone": zone,
                    "vpc": vpc,
                    "addresses": [address],
                }
            )

    def state(self, group_arn, target, port):
        return self.groups[group_arn]["targets"][(target, port)]["state"]


@pytest.fixture
def aws(panorama):
    fake = FakeAws(panorama.log)
    fw = panorama.add(FakeFirewall(SERIAL))
    # A VM-Series instance: management interface plus two dataplane interfaces.
    fake.instance(INSTANCE, "us-east-1a", VPC, fw.mgmt_ip, "10.0.1.10", "10.0.2.10")
    fake.instance(PEER, "us-east-1a", VPC, "10.0.1.20", "10.0.2.20")
    fake.group(
        GWLB_GROUP,
        "instance",
        VPC,
        [GWLB],
        [(INSTANCE, 6081, None, "healthy"), (PEER, 6081, None, "healthy")],
    )
    fake.group(
        NLB_GROUP,
        "ip",
        VPC,
        [NLB],
        [("10.0.2.10", 443, "us-east-1a", "healthy"), ("10.0.2.20", 443, "us-east-1a", "healthy")],
    )
    # The same address in another VPC belongs to something else and must never be touched.
    fake.group(
        ELSEWHERE,
        "ip",
        OTHER_VPC,
        [APP],
        [("10.0.2.10", 443, "us-east-1c", "healthy"), ("10.0.2.30", 443, "us-east-1c", "healthy")],
    )
    # Fewer sessions while drained, most of them back once registered again.
    fw.sessions = lambda: 1000 if not fake.writes else 40 if fake.writes[-1][0] == "deregister" else 900
    fake.fw = fw
    return fake


@pytest.fixture
def api(settings):
    return TestClient(create_app(settings), headers={"Authorization": "Bearer " + settings.token})


def body(credentials=CREDENTIALS, **drain):
    request = {
        "serial": SERIAL,
        "target_version": TARGET,
        "allowed_source_versions": ["10.2.9-h1"],
        "tech_support": False,
        "aws_drain": {"regions": [REGION], "drain_seconds": 120, "balance_wait_seconds": 60, **drain},
    }
    return {**request, "aws_credentials": credentials} if credentials else request


def submit(api, payload=None, **drain):
    response = api.post("/api/v1/panos/jobs", json=payload or body(**drain))
    assert response.status_code == 202, response.text
    return response.json()


def again(fw):
    """Back on the source version, for another upgrade job in the same test."""
    fw.version, fw.installed = "10.2.9-h1", None


def stored_bytes(store):
    """Everything the store has on disk, including the write-ahead log."""
    path = Path(store.path)
    return b"".join(p.read_bytes() for p in path.parent.glob(path.name + "*"))


def test_drains_before_install_and_restores_after_validation(settings, store, panorama, aws, api):
    queued = submit(api)
    job = work(settings, store, aws=aws)
    assert job["status"] == "succeeded", job["result"]
    log = [e for e in panorama.log if e[0] == "aws" or e[1] in ("install " + TARGET, "restart")]
    assert log == [
        ("aws", "deregister fw-gwlb"),
        ("aws", "deregister fw-nlb-ip"),
        (SERIAL, "install " + TARGET),
        (SERIAL, "restart"),
        ("aws", "register fw-gwlb"),
        ("aws", "register fw-nlb-ip"),
    ]
    # Only this firewall's targets, and never the same address in another VPC.
    assert aws.writes == [
        ("deregister", "fw-gwlb", [INSTANCE]),
        ("deregister", "fw-nlb-ip", ["10.0.2.10"]),
        ("register", "fw-gwlb", [INSTANCE]),
        ("register", "fw-nlb-ip", ["10.0.2.10"]),
    ]
    assert aws.state(ELSEWHERE, "10.0.2.10", 443) == "healthy"
    assert aws.state(GWLB_GROUP, INSTANCE, 6081) == "healthy"
    drain = job["result"]["aws_drain"]
    assert [g["name"] for g in drain["target_groups"]] == ["fw-gwlb", "fw-nlb-ip"]
    assert drain["regions"][REGION]["instance_ids"] == [INSTANCE]
    assert drain["target_groups"][0]["load_balancers"] == [{"name": "fw-gwlb", "type": "gateway"}]
    assert not drain["target_groups"][0]["cross_zone"]
    assert drain["restored"] and drain["pending_restore"] == []
    assert drain["sessions_before_drain"] == 1000 and drain["sessions_after_drain"] == 40
    balance = drain["balance"]
    assert balance["passed"] and balance["sessions"] == 900 and balance["change_percent"] == -10.0
    assert balance["tolerance_percent"] == 25
    steps = job["result"]["completed_steps"]
    assert (
        steps.index("aws_drain")
        < steps.index("install:" + SERIAL)
        < steps.index("validate_traffic:" + SERIAL)
        < steps.index("aws_restore")
        < steps.index("aws_balance")
    )
    reserved = next(e for e in store.events(job["id"], 0, 5000) if e["step"] == "resources_reserved")
    assert {"aws-target-group:" + GWLB_GROUP, "aws-target-group:" + NLB_GROUP} <= set(
        reserved["data"]["keys"]
    )
    # The credentials reached the AWS client and nowhere else.
    assert aws.credentials[0] == {**CREDENTIALS, "expiration": None}
    assert "aws_credentials" not in job["request"] and "aws_credentials" not in queued["request"]
    assert {"kind": "aws", "target": "aws:" + REGION, "outcome": "authenticated"}.items() <= next(
        u for u in job["credential_usage"] if u.get("kind") == "aws"
    ).items()
    with pytest.raises(Conflict):
        Vault(store, settings.credential_key_file).job_password(job["id"])  # erased once finished
    everything = stored_bytes(store) + json.dumps(store.events(job["id"], 0, 5000)).encode()
    assert SECRET.encode() not in everything and TOKEN.encode() not in everything


def test_draining_the_last_healthy_target_of_a_zone_is_refused(settings, store, panorama, aws, api):
    aws.groups[GWLB_GROUP]["targets"][(PEER, 6081)]["state"] = "unhealthy"
    submit(api)
    job = work(settings, store, aws=aws)
    assert job["status"] == "failed"
    assert (
        "fw-gwlb: cross-zone load balancing is off and 0 other healthy targets remain in us-east-1a"
        in (job["result"]["error"])
    )
    assert aws.writes == [] and aws.fw.writes == [] and not job["lock_held"]


def test_capacity_is_counted_per_zone_only_without_cross_zone_balancing(settings, store, panorama, aws, api):
    aws.zones[PEER] = "us-east-1b"
    submit(api)
    job = work(settings, store, aws=aws)
    assert job["status"] == "failed" and "remain in us-east-1a" in job["result"]["error"]
    assert aws.writes == []
    aws.groups[GWLB_GROUP]["cross_zone"] = "true"
    submit(api)
    job = work(settings, store, aws=aws)
    assert job["status"] == "succeeded", job["result"]
    assert ("deregister", "fw-gwlb", [INSTANCE]) in aws.writes


def test_credentials_that_expire_before_the_firewall_is_back_are_refused(settings, store, panorama, aws, api):
    soon = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    submit(api, body({**CREDENTIALS, "expiration": soon}))
    job = work(settings, store, aws=aws)
    assert job["status"] == "failed" and "AWS credentials expire in" in job["result"]["error"]
    assert aws.writes == [] and aws.fw.writes == []
    later = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    submit(api, body({**CREDENTIALS, "expiration": later}))
    assert work(settings, store, aws=aws)["status"] == "succeeded"
    assert aws.credentials[-1]["expiration"] == later and aws.writes


def test_an_unvalidated_upgrade_stays_drained_until_manually_completed(settings, store, panorama, aws, api):
    aws.fw.bgp_after_upgrade = "Idle"
    submit(api)
    job = work(settings, store, aws=aws)
    assert job["status"] == "needs_review" and job["lock_held"]
    assert [w[0] for w in aws.writes] == ["deregister", "deregister"]
    assert aws.state(GWLB_GROUP, INSTANCE, 6081) == "draining"
    aws.fw.bgp_after_upgrade = None
    decide(store, job)
    job = work(settings, store, aws=aws)  # the credentials are kept while a job can resume
    assert job["status"] == "manually_completed", job["result"]
    assert aws.state(GWLB_GROUP, INSTANCE, 6081) == "healthy"


def test_a_firewall_that_does_not_come_back_is_left_drained_for_recovery(settings, store, panorama, aws, api):
    aws.fw.boot_polls = 10**6  # never answers after the reboot
    submit(api, {**body(), "reboot_timeout": 300})
    job = work(settings, store, aws=aws)
    assert job["status"] == "recovery_required"
    # The result names exactly what to register again by hand.
    pending = job["result"]["aws_drain"]["pending_restore"]
    assert {(p["target_group_name"], p["id"], p["port"]) for p in pending} == {
        ("fw-gwlb", INSTANCE, 6081),
        ("fw-nlb-ip", "10.0.2.10", 443),
    }
    assert [w[0] for w in aws.writes] == ["deregister", "deregister"]


def test_traffic_that_does_not_come_back_is_reported(settings, store, panorama, aws, api):
    aws.fw.sessions = lambda: 1000 if not aws.writes else 200
    submit(api)
    job = work(settings, store, aws=aws)
    assert job["status"] == "completed_with_warnings", job["result"]
    balance = job["result"]["aws_drain"]["balance"]
    assert not balance["passed"] and balance["samples"] == [200, 200, 200]
    assert "200 sessions is -80.0% from 1000 before the drain; within 25% required" in balance["problems"][0]
    aws.writes.clear()
    again(aws.fw)
    submit(api, on_unbalanced="fail")
    job = work(settings, store, aws=aws)
    # The upgraded firewall stays registered; the job holds its locks (a batch goes no further)
    # until an operator resolves it.
    assert job["status"] == "recovery_required" and job["lock_held"]
    assert "traffic has not balanced back" in job["result"]["error"]
    assert aws.state(GWLB_GROUP, INSTANCE, 6081) == "healthy"
    assert job["result"]["aws_drain"]["pending_restore"] == []


@pytest.mark.parametrize(
    "after,tolerance,passed",
    [
        (800, 25, True),  # -20%
        (750, 25, True),  # -25%: on the boundary
        (740, 25, False),  # -26%
        (1300, 25, False),  # +30%: more than before is outside the tolerance too
        (1300, 40, True),
    ],
)
def test_sessions_must_be_within_the_tolerance_either_way(
    settings, store, panorama, aws, api, after, tolerance, passed
):
    aws.fw.sessions = lambda: 1000 if not aws.writes or aws.writes[-1][0] == "deregister" else after
    submit(api, session_tolerance_percent=tolerance)
    job = work(settings, store, aws=aws)
    assert job["status"] == ("succeeded" if passed else "completed_with_warnings"), job["result"]
    balance = job["result"]["aws_drain"]["balance"]
    assert balance["passed"] is passed and balance["sessions"] == after
    assert balance["change_percent"] == round(100 * (after - 1000) / 1000, 1)


def test_the_tolerance_is_a_percent():
    base = {"serial": SERIAL, "target_version": TARGET, "allowed_source_versions": ["10.2.9-h1"]}
    for bad in (0, 101):
        with pytest.raises(ValueError):
            PanosUpgradeRequest.model_validate(
                {**base, "aws_drain": {"regions": [REGION], "session_tolerance_percent": bad}}
            )
    for removed in ("balance_metric", "balance_percent"):
        with pytest.raises(ValueError, match="Extra inputs"):
            PanosUpgradeRequest.model_validate({**base, "aws_drain": {"regions": [REGION], removed: 1}})


def test_a_target_unhealthy_before_the_drain_is_registered_but_not_waited_for(
    settings, store, panorama, aws, api
):
    aws.groups[NLB_GROUP]["targets"][("10.0.2.10", 443)]["state"] = "unhealthy"
    aws.stay_unhealthy.add(("10.0.2.10", 443))
    submit(api)
    job = work(settings, store, aws=aws)
    assert job["status"] == "succeeded", job["result"]
    assert ("register", "fw-nlb-ip", ["10.0.2.10"]) in aws.writes


def test_targets_that_never_become_healthy_fail_the_job(settings, store, panorama, aws, api):
    aws.stay_unhealthy.add((INSTANCE, 6081))
    submit(api, healthy_timeout_seconds=60)
    job = work(settings, store, aws=aws)
    assert job["status"] == "recovery_required"
    assert "not healthy after 60 s: fw-gwlb " + INSTANCE + " (initial)" in job["result"]["error"]
    assert job["result"]["aws_drain"]["pending_restore"] == []  # registered: nothing left to recover


class CancelDuringDrain(Clock):
    def __init__(self, aws, store, job_id):
        self.aws, self.store, self.job_id = aws, store, job_id

    def sleep(self, seconds):
        if self.aws.writes and self.aws.writes[-1][0] == "deregister":
            self.store.act(self.job_id, "cancel")
        super().sleep(seconds)


def test_cancelling_during_the_drain_registers_the_targets_again(settings, store, panorama, aws, api):
    from netops_executor.panos_engine import PanosRunner

    queued = submit(api)
    job = store.claim("w")
    clock = CancelDuringDrain(aws, store, queued["id"])
    PanosRunner(settings, store, job, "w", sleep=clock.sleep, clock=clock.clock, aws=aws).run()
    job = store.get(queued["id"])
    assert job["status"] == "cancelled", job["result"]
    assert [w[0] for w in aws.writes] == ["deregister", "deregister", "register", "register"]
    assert not any(w.startswith(("install", "restart")) for w in aws.fw.writes)


def test_pairs_are_refused(settings, store, panorama, api):
    fake = FakeAws(panorama.log)
    a, _ = pair(panorama)
    submit(api, {**body(), "serial": a.serial})
    job = work(settings, store, aws=fake)
    assert job["status"] == "failed" and "standalone firewalls" in job["result"]["error"]
    assert fake.writes == []


def test_addresses_on_two_instances_are_never_guessed(settings, store, panorama, aws, api):
    # Overlapping address space: another VPC has an instance with the same management address.
    aws.instance("i-0aaaaaaaaaaaaaaa1", "us-east-1c", OTHER_VPC, aws.fw.mgmt_ip)
    submit(api)
    job = work(settings, store, aws=aws)
    assert job["status"] == "failed" and "on 2 EC2 instances" in job["result"]["error"]
    for narrowed in ({"vpc_ids": [VPC]}, {"instance_ids": [INSTANCE]}):
        again(aws.fw)
        aws.writes.clear()
        submit(api, **narrowed)
        assert work(settings, store, aws=aws)["status"] == "succeeded"
        assert ("deregister", "fw-gwlb", [INSTANCE]) in aws.writes


def test_an_on_premises_firewall_is_found_by_its_addresses(settings, store, panorama, api):
    fake = FakeAws(panorama.log)
    fw = panorama.add(FakeFirewall(SERIAL))
    # Registered by address from outside the VPC (zone all); no AWS interface carries it.
    fake.group(
        NLB_GROUP,
        "ip",
        VPC,
        [NLB],
        [("10.0.1.10", 443, "all", "healthy"), ("10.0.1.11", 443, "all", "healthy")],
    )
    fake.group(ELSEWHERE, "ip", OTHER_VPC, [APP], [("10.0.2.10", 443, "us-east-1c", "healthy")])
    fake.balancer_cross_zone = "true"
    submit(api)
    job = work(settings, store, aws=fake)
    assert job["status"] == "succeeded", job["result"]
    assert [g["name"] for g in job["result"]["aws_drain"]["target_groups"]] == ["fw-nlb-ip"]
    assert ("deregister", "fw-nlb-ip", ["10.0.1.10"]) in fake.writes
    assert fw.writes[-1] == "restart"


def test_a_firewall_in_no_target_group_fails_before_any_change(settings, store, panorama, api):
    fake = FakeAws(panorama.log)
    fw = panorama.add(FakeFirewall(SERIAL))
    submit(api)
    job = work(settings, store, aws=fake)
    assert job["status"] == "failed"
    assert "not a target of any load balancer target group in us-east-1" in job["result"]["error"]
    assert fw.writes == []


def test_the_api_keeps_credentials_out_of_every_stored_request(settings, store, panorama, api):
    response = api.post("/api/v1/panos/jobs", json=body(credentials=None))
    assert response.status_code == 422 and "aws_drain needs aws_credentials" in response.text
    loose = {**body(credentials=None), "aws_credentials": CREDENTIALS}
    del loose["aws_drain"]
    response = api.post("/api/v1/panos/jobs", json=loose)
    assert response.status_code == 422 and SECRET not in response.text
    # Previewing the plan needs no credentials.
    plan = api.post("/api/v1/panos/plan", json=body(credentials=None))
    assert plan.status_code == 200
    assert {"aws_discover_target_groups", "aws_register_targets_and_wait_healthy"} <= set(
        plan.json()["steps"]
    )
    # A preload drains nothing, so it needs none either.
    assert (
        api.post("/api/v1/panos/jobs", json={**body(credentials=None), "stage_only": True}).status_code == 202
    )
    first = api.post("/api/v1/panos/jobs", json=body(), headers={"Idempotency-Key": "aws-1"})
    again = api.post("/api/v1/panos/jobs", json=body(), headers={"Idempotency-Key": "aws-1"})
    assert first.status_code == again.status_code == 202 and first.json()["id"] == again.json()["id"]
    other = body({**CREDENTIALS, "secret_access_key": "another-secret"})
    assert api.post("/api/v1/panos/jobs", json=other, headers={"Idempotency-Key": "aws-1"}).status_code == 409
    assert SECRET not in first.text and SECRET.encode() not in stored_bytes(store)


def test_batches_take_credentials_once_and_seal_them_into_each_job(settings, store, panorama, api):
    defaults = {k: v for k, v in body(credentials=None).items() if k != "serial"}
    batch = {
        "name": "aws edge",
        "defaults": defaults,
        "waves": [{"wave": 1, "serials": ["0079510001", "0079510003"], "upgrade_at_a_time": 2}],
    }
    response = api.post("/api/v1/panos/upgrade-batches", json=batch)
    assert response.status_code == 422 and "top level of the batch" in response.text
    leaked = {**batch, "defaults": {**defaults, "aws_credentials": CREDENTIALS}}
    response = api.post("/api/v1/panos/upgrade-batches", json=leaked)
    assert response.status_code == 422 and SECRET not in response.text
    created = api.post(
        "/api/v1/panos/upgrade-batches",
        json={**batch, "aws_credentials": CREDENTIALS},
        headers={"Idempotency-Key": "aws-batch"},
    )
    assert created.status_code == 202, created.text
    vault = Vault(store, settings.credential_key_file)
    jobs = [j["id"] for j in created.json()["jobs"]]
    assert len(jobs) == 2
    for job_id in jobs:
        assert json.loads(vault.job_password(job_id))["secret_access_key"] == SECRET
    replay = api.post(
        "/api/v1/panos/upgrade-batches",
        json={**batch, "aws_credentials": {**CREDENTIALS, "session_token": "different"}},
        headers={"Idempotency-Key": "aws-batch"},
    )
    assert replay.status_code == 409
    assert SECRET.encode() not in stored_bytes(store)


def test_model_rules():
    base = {"serial": SERIAL, "target_version": TARGET, "allowed_source_versions": ["10.2.9-h1"]}
    drain = {"regions": [REGION]}
    with pytest.raises(ValueError, match="not both"):
        PanosUpgradeRequest.model_validate({**base, "aws_drain": drain, "f5_drain": {"device": "192.0.2.50"}})
    with pytest.raises(ValueError, match="session_token"):
        PanosUpgradeRequest.model_validate(
            {**base, "aws_drain": drain, "aws_credentials": {**CREDENTIALS, "session_token": "has space"}}
        )
    with pytest.raises(ValueError):
        PanosUpgradeRequest.model_validate(
            {**base, "aws_drain": {**drain, "target_addresses": ["not-an-address"]}}
        )
    request = PanosUpgradeRequest.model_validate({**base, "aws_drain": drain, "stage_only": True})
    assert not request.drains_aws() and "aws_discover_target_groups" not in request.plan()
