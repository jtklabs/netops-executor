"""The read-only AWS drain check: everything an aws_drain upgrade checks, and no change anywhere."""

from datetime import datetime, timedelta, timezone

import pytest
from conftest import Clock
from test_panos import FakeFirewall, pair
from test_panos import panorama as panorama_fixture
from test_panos_aws_drain import (
    CREDENTIALS,
    GWLB,
    GWLB_GROUP,
    INSTANCE,
    NLB_GROUP,
    PEER,
    REGION,
    SECRET,
    SERIAL,
    VPC,
    FakeAws,
    stored_bytes,
)
from test_panos_aws_drain import api as api_fixture
from test_panos_aws_drain import aws as aws_fixture

from netops_executor.credentials import Vault
from netops_executor.panos_aws_check import PanosAwsCheckRunner
from netops_executor.store import Conflict

panorama, aws, api = panorama_fixture, aws_fixture, api_fixture


def body(credentials=CREDENTIALS, **drain):
    request = {"serial": SERIAL, "aws_drain": {"regions": [REGION], "drain_seconds": 300, **drain}}
    return {**request, "aws_credentials": credentials} if credentials else request


def check(api, payload=None, **drain):
    response = api.post("/api/v1/panos/aws-drain/check", json=payload or body(**drain))
    assert response.status_code == 202, response.text
    return response.json()


def work(settings, store, fake):
    job = store.claim("w")
    clock = Clock()
    PanosAwsCheckRunner(settings, store, job, "w", sleep=clock.sleep, clock=clock.clock, aws=fake).run()
    return store.get(job["id"])


def test_a_ready_firewall_is_reported_and_nothing_changes(settings, store, panorama, aws, api):
    queued = check(api)
    assert queued["kind"] == "panos_aws_check" and queued["queue"] == "priority"
    assert "aws_credentials" not in queued["request"]
    job = work(settings, store, aws)
    assert job["status"] == "succeeded", job["result"]
    result = job["result"]["aws_check"]
    assert result["ready"] and result["problems"] == []
    assert result["would_deregister"] == [
        {
            "region": REGION,
            "target_group": "fw-gwlb",
            "load_balancers": ["fw-gwlb"],
            "cross_zone": False,
            "healthy_others": 1,
            "targets": [{"id": INSTANCE, "port": 6081, "zone": "us-east-1a", "state": "healthy"}],
        },
        {
            "region": REGION,
            "target_group": "fw-nlb-ip",
            "load_balancers": ["fw-nlb"],
            "cross_zone": False,
            "healthy_others": 1,
            "targets": [{"id": "10.0.2.10", "port": 443, "zone": "us-east-1a", "state": "healthy"}],
        },
    ]
    assert "no expiration given" in result["credentials"]["note"]
    assert "RegisterTargets" in result["not_checked"]
    assert job["result"]["aws_drain"]["regions"][REGION]["identity"].endswith("assumed-role/netops-drain/job")
    assert job["result"]["firewall"]["ha_enabled"] is False
    # Read-only: no AWS writes, no firewall writes, no Panorama writes.
    assert aws.writes == [] and aws.fw.writes == [] and panorama.writes == []
    assert not job["lock_held"]
    with pytest.raises(Conflict):
        Vault(store, settings.credential_key_file).job_password(job["id"])
    assert SECRET.encode() not in stored_bytes(store)


def test_problems_are_all_reported_rather_than_failing(settings, store, panorama, aws, api):
    aws.groups[GWLB_GROUP]["targets"][(PEER, 6081)]["state"] = "unhealthy"
    aws.groups[NLB_GROUP]["targets"][("10.0.2.20", 443)]["state"] = "unhealthy"
    soon = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    check(api, body({**CREDENTIALS, "expiration": soon}))
    job = work(settings, store, aws)
    assert job["status"] == "completed_with_warnings", job["result"]
    result = job["result"]["aws_check"]
    assert not result["ready"] and len(result["problems"]) == 3
    assert "AWS credentials expire in" in result["problems"][0]
    assert result["problems"][1].startswith("target group fw-gwlb: cross-zone load balancing is off")
    assert result["problems"][2].startswith("target group fw-nlb-ip:")
    assert 0 < result["credentials"]["expires_in_seconds"] <= 600
    assert result["credentials"]["needed_seconds"] == 300 + 1800
    assert aws.writes == []


def test_a_pair_is_reported_as_not_drainable(settings, store, panorama, api):
    fake = FakeAws(panorama.log)
    a, _ = pair(panorama)
    fake.instance(INSTANCE, "us-east-1a", VPC, a.mgmt_ip)
    fake.instance(PEER, "us-east-1a", VPC, "10.0.9.9")
    fake.group(
        GWLB_GROUP,
        "instance",
        VPC,
        [GWLB],
        [(INSTANCE, 6081, None, "healthy"), (PEER, 6081, None, "healthy")],
    )
    check(api, {**body(), "serial": a.serial})
    job = work(settings, store, fake)
    assert job["status"] == "completed_with_warnings", job["result"]
    assert "HA pair" in job["result"]["aws_check"]["problems"][0]
    assert fake.writes == []


def test_a_firewall_in_no_target_group_fails_the_check(settings, store, panorama, api):
    fake = FakeAws(panorama.log)
    panorama.add(FakeFirewall(SERIAL))
    check(api)
    job = work(settings, store, fake)
    assert job["status"] == "failed" and "not a target of any load balancer" in job["result"]["error"]
    assert not job["lock_held"]


def test_a_firewall_panorama_does_not_manage_fails_the_check(settings, store, panorama, api):
    check(api)
    job = work(settings, store, FakeAws(panorama.log))
    assert job["status"] == "failed" and "not managed by Panorama panorama" in job["result"]["error"]


def test_the_check_never_waits_for_an_upgrade_of_the_firewall(settings, store, panorama, aws, api):
    upgrade = store.submit({"serial": SERIAL}, "panos:" + SERIAL, kind="panos_upgrade")
    assert store.claim("w1")["id"] == upgrade["id"]
    check(api)
    assert store.claim("w2")["kind"] == "panos_aws_check"


def test_a_lost_worker_fails_the_check_and_frees_it(settings, store, panorama, aws, api):
    queued = check(api)
    store.claim("w")
    with store.connect() as db:
        db.execute("UPDATE jobs SET heartbeat=0 WHERE id=?", (queued["id"],))
    store.reap(1)
    job = store.get(queued["id"])
    assert job["status"] == "failed" and not job["lock_held"]
    assert job["result"]["error_code"] == "worker_lost"


@pytest.mark.parametrize(
    "payload,status,text",
    [
        (body(credentials=None), 422, "needs aws_credentials"),
        ({**body(), "panorama": "missing"}, 422, "unknown Panorama"),
        ({**body(), "target_version": "11.1.6-h3"}, 422, ""),  # upgrade fields belong to upgrades
        ({**body(), "aws_drain": {"drain_seconds": 300}}, 422, ""),  # regions are required
    ],
)
def test_requests_are_checked_before_queueing(settings, panorama, api, payload, status, text):
    response = api.post("/api/v1/panos/aws-drain/check", json=payload)
    assert response.status_code == status and text in response.text
    assert SECRET not in response.text
