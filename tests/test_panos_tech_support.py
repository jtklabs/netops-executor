"""PAN-OS tech support jobs: generated on the firewall and downloaded from it, never through Panorama."""

import pytest
from conftest import Clock
from fastapi.testclient import TestClient
from test_panos import FakeFirewall
from test_panos import panorama as panorama_fixture

from netops_executor.api import create_app
from netops_executor.panos_models import PanosTechSupportRequest
from netops_executor.panos_tech_support import PanosTechSupportRunner

panorama = panorama_fixture
SERIAL = "0079510001"


@pytest.fixture
def api(settings):
    return TestClient(create_app(settings), headers={"Authorization": "Bearer " + settings.token})


def submit(api, **body):
    response = api.post("/api/v1/panos/tech-support/jobs", json={"serial": SERIAL, **body})
    assert response.status_code == 202, response.text
    return response.json()


class During(Clock):
    """A test clock that calls back once, on the job's first wait."""

    def __init__(self, callback=None):
        self.now, self.callback = 0, callback

    def sleep(self, seconds):
        if self.callback:
            self.callback()
            self.callback = None
        super().sleep(seconds)


def work(settings, store, during=None):
    job = store.claim("w")
    clock = During(during)
    PanosTechSupportRunner(settings, store, job, "w", sleep=clock.sleep, clock=clock.clock).run()
    return store.get(job["id"])


def files(settings):
    return sorted(p.name for p in settings.backup_root.rglob("*techsupport*"))


def test_panorama_gives_the_address_and_the_firewall_gives_the_file(settings, store, panorama, api):
    fw = panorama.add(FakeFirewall(SERIAL))
    fw.export_polls = 2  # generation takes a couple of polls
    queued = submit(api)
    assert queued["kind"] == "panos_tech_support" and queued["device"] == SERIAL
    assert queued["queue"] == "priority" and queued["lock_key"] == "panos:" + SERIAL
    job = work(settings, store)
    assert job["status"] == "succeeded", job["result"]
    assert job["result"]["firewall"] == {
        "serial": SERIAL,
        "address": fw.mgmt_ip,
        "address_source": "panorama",
        "hostname": "fw-" + SERIAL,
        "model": "PA-3220",
        "version": "10.2.9-h1",
    }
    # Generated and downloaded on the firewall's own API; nothing changed anywhere.
    assert fw.direct_exports == 5  # start, three status polls, download
    assert fw.writes == [] and panorama.writes == []
    tech = job["result"]["tech_support"]
    assert tech["bytes"] == len(b"tech-support-archive") and not job["lock_held"]
    assert api.get(tech["download"]).content == b"tech-support-archive"
    path = settings.backup_root / job["result"]["artifacts"][0]["path"]
    assert path.parent.name == SERIAL and oct(path.stat().st_mode & 0o777) == "0o600"
    steps = [e["step"] for e in store.events(job["id"], 0, 5000)]
    assert steps.index("firewall_verified") < steps.index("tech_support_started")
    # Not an upgrade: no stabilization wait holds the firewall's lock afterwards.
    assert "stabilization" not in job["result"] and "stabilization_started" not in steps


def test_an_address_in_the_payload_leaves_panorama_out_entirely(settings, store, panorama, api):
    fw = panorama.add(FakeFirewall(SERIAL))
    panorama.reject_probe = True  # any use of Panorama would fail the job
    submit(api, address=fw.mgmt_ip, backup_directory="tac/case-123")
    job = work(settings, store)
    assert job["status"] == "succeeded", job["result"]
    assert panorama.contacted == 0
    assert job["result"]["firewall"]["address_source"] == "request"
    assert job["result"]["artifacts"][0]["path"].startswith("tac/case-123/")


def test_an_address_that_answers_as_another_firewall_is_refused(settings, store, panorama, api):
    panorama.add(FakeFirewall(SERIAL))
    other = panorama.add(FakeFirewall("0079510002"))
    submit(api, address=other.mgmt_ip)
    job = work(settings, store)
    assert job["status"] == "failed"
    assert "answers as serial 0079510002, not " + SERIAL in job["result"]["error"]
    assert other.direct_exports == 0 and files(settings) == []


def test_a_failed_export_keeps_no_partial_file(settings, store, panorama, api):
    panorama.add(FakeFirewall(SERIAL)).tech_support_fails = True
    submit(api)
    job = work(settings, store)
    assert job["status"] == "failed" and "tech support failed" in job["result"]["error"]
    assert files(settings) == [] and not job["lock_held"]


def test_a_firewall_without_a_credential_explains_what_to_set(settings, store, panorama, api):
    # The saved firewall API key names serials ...0001 to ...0004 only.
    panorama.add(FakeFirewall("0079510009"))
    api.post("/api/v1/panos/tech-support/jobs", json={"serial": "0079510009"})
    job = work(settings, store)
    assert job["status"] == "failed"
    assert "directly at 198.51.100.19" in job["result"]["error"]
    assert "firewall_credential_profiles" in job["result"]["error"]


def test_cancelling_while_the_file_is_generated_keeps_nothing(settings, store, panorama, api):
    panorama.add(FakeFirewall(SERIAL)).export_polls = 10
    queued = submit(api)
    job = work(settings, store, during=lambda: store.act(queued["id"], "cancel"))
    assert job["status"] == "cancelled" and not job["lock_held"]
    assert files(settings) == []


def test_it_waits_for_an_upgrade_holding_the_firewall(settings, store, panorama, api):
    upgrade = store.submit({"serial": SERIAL}, "panos:" + SERIAL, kind="panos_upgrade")
    assert store.claim("w1")["id"] == upgrade["id"]
    submit(api)
    assert store.claim("w2") is None
    store.finish(upgrade["id"], "w1", "succeeded")
    assert store.claim("w2")["kind"] == "panos_tech_support"


def test_a_lost_worker_fails_the_job_and_frees_the_firewall(settings, store, panorama, api):
    queued = submit(api)
    store.claim("w")
    with store.connect() as db:
        db.execute("UPDATE jobs SET heartbeat=0 WHERE id=?", (queued["id"],))
    store.reap(1)
    job = store.get(queued["id"])
    assert job["status"] == "failed" and not job["lock_held"]
    assert job["result"]["error_code"] == "worker_lost"


@pytest.mark.parametrize(
    "body,status",
    [
        ({"panorama": "missing"}, 422),  # no address and no such Panorama
        ({"panorama": "missing", "address": "192.0.2.10"}, 202),  # Panorama not needed
        ({"address": "not an address"}, 422),
        ({"backup_directory": "../escape"}, 422),
        ({"tech_support_timeout": 30}, 422),
        ({"stabilization_seconds": 60}, 422),  # upgrades only
    ],
)
def test_requests_are_checked_before_queueing(settings, panorama, api, body, status):
    response = api.post("/api/v1/panos/tech-support/jobs", json={"serial": SERIAL, **body})
    assert response.status_code == status, response.text


def test_plan_skips_the_lookup_when_the_address_is_given():
    assert PanosTechSupportRequest(serial=SERIAL).plan()[0] == "panorama_address_lookup"
    assert PanosTechSupportRequest(serial=SERIAL, address="fw1.example.net").plan() == [
        "connect_and_verify_serial",
        "generate_tech_support",
        "download_tech_support",
    ]
