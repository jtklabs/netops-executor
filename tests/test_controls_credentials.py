import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import Clock, FakeDevice
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from test_engine import execute, reboot_options

from netops_executor.api import create_app
from netops_executor.credentials import AuthenticationRejected, Credential, Selector, Vault, initialize_key
from netops_executor.engine import Runner
from netops_executor.execution_models import Batch
from netops_executor.store import CancelRequested, Conflict, NeedsReview


def vault_for(settings, store):
    settings.credential_key_file = settings.data_dir / "vault.key"
    initialize_key(settings.credential_key_file)
    return Vault(store, settings.credential_key_file)


def test_vault_encrypt_idempotence_revision_rotation(settings, store):
    vault = vault_for(settings, store)
    secret = "unique-sensitive-password-9325"
    request = Credential(kind="ssh", username="root", password=secret)
    assert vault.put("primary", request)["revision"] == 1
    assert vault.put("primary", request)["revision"] == 1
    with store.connect() as db:
        ciphertext = db.execute("SELECT secret FROM credentials").fetchone()[0]
        assert secret.encode() not in ciphertext
    assert secret not in json.dumps(vault.list())
    old = settings.credential_key_file.read_bytes()
    new = Fernet.generate_key() + b"\n"
    settings.credential_key_file.write_bytes(new + old)
    vault.rotate()
    settings.credential_key_file.write_bytes(new)
    assert vault.candidates("ssh")[0]["password"] == secret
    assert vault.put("primary", request.model_copy(update={"priority": 10}))["revision"] == 2
    settings.credential_key_file.chmod(0o644)
    with pytest.raises(Conflict, match="owner-only"):
        vault.candidates("ssh")


def test_fallback_audit_cooldown_scope_and_revisions(settings, store):
    vault = vault_for(settings, store)
    vault.put(
        "tacacs",
        Credential(
            kind="ssh", username="tacacs", password="primary-secret", priority=1, targets=["192.0.2.10"]
        ),
    )
    vault.put("local", Credential(kind="ssh", username="root", password="local-secret", priority=2))
    events = []
    selector = Selector(vault, "ssh", "192.0.2.10", audit=events.append)
    assert selector.run(lambda c: c["id"]) == "tacacs"
    attempts = []

    def post_reboot(c):
        attempts.append(c["id"])
        if c["id"] == "tacacs":
            raise AuthenticationRejected()
        return c["id"]

    assert selector.run(post_reboot) == "local"
    assert attempts == ["tacacs", "local"]
    assert events[-1]["previous"] == "tacacs"
    assert [e["outcome"] for e in events] == ["authenticated", "rejected", "authenticated"]
    other = Selector(vault, "ssh", "192.0.2.10", audit=events.append)
    assert other.run(lambda c: c["id"]) == "local"
    vault.put("tacacs", Credential(kind="ssh", username="tacacs", password="new-secret", priority=1))
    assert (
        other.run(lambda c: c["id"]) == "local"
    )  # Last authenticated is preferred within a connection lifecycle.
    assert Selector(vault, "ssh", "192.0.2.10").run(lambda c: c["id"]) == "tacacs"
    assert "primary-secret" not in json.dumps(events)
    assert selector.redact("local-secret and primary-secret") == "[REDACTED] and [REDACTED]"


def test_no_fallback_on_network_errors(settings, store):
    vault = vault_for(settings, store)
    for profile in ("a", "b"):
        vault.put(profile, Credential(kind="ssh", username="u", password="secret"))
    tried = []

    def failure(c):
        tried.append(c["id"])
        raise TimeoutError()

    with pytest.raises(TimeoutError):
        Selector(vault, "ssh", "host").run(failure)
    assert tried == ["a"]
    with pytest.raises(Conflict):
        Selector(vault, "ssh", "host", ["missing"]).run(failure)


def test_api_new_jobs_and_secret_errors(settings, store):
    vault_for(settings, store)
    client = TestClient(create_app(settings))
    headers = {"Authorization": "Bearer " + settings.token}
    secret = "credential-secret-not-echoed"
    response = client.put(
        "/api/v1/credentials/local", headers=headers, json={"kind": "ssh", "password": secret}
    )
    assert response.status_code == 422
    assert secret not in response.text
    response = client.put(
        "/api/v1/credentials/local",
        headers=headers,
        json={"kind": "ssh", "username": "root", "password": secret},
    )
    assert response.status_code == 200 and secret not in response.text
    assert secret not in client.get("/api/v1/credentials", headers=headers).text
    response = client.post(
        "/api/v1/ssh/jobs",
        headers=headers,
        json={"device": "192.0.2.22", "commands": [{"command": "show version"}]},
    )
    assert response.status_code == 202, response.text
    assert response.json()["request"]["credential_profiles"] is None
    batch = {
        "name": "test",
        "defaults": {},
        "waves": [
            {"wave": 1, "upgrade_at_a_time": 2, "ips": ["192.0.2.10", "192.0.2.11"]},
            {"wave": 2, "ips": ["192.0.2.12"]},
        ],
    }
    response = client.post(
        "/api/v1/upgrade-batches", headers={**headers, "Idempotency-Key": "batch-a"}, json=batch
    )
    assert response.status_code == 202, response.text
    assert response.json()["device_count"] == 3
    assert (
        client.post(
            "/api/v1/upgrade-batches", headers={**headers, "Idempotency-Key": "batch-a"}, json=batch
        ).json()["id"]
        == response.json()["id"]
    )


def test_wave_barrier_and_concurrent_claims(store):
    batch = Batch(
        name="waves",
        waves=[
            {"wave": 1, "upgrade_at_a_time": 2, "ips": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]},
            {"wave": 2, "upgrade_at_a_time": 1, "ips": ["192.0.2.4"]},
        ],
    )
    result = store.create_batch(batch, "waves", lambda ip: "endpoint:" + ip)
    with ThreadPoolExecutor(max_workers=4) as pool:
        claims = list(pool.map(store.claim, ["w1", "w2", "w3", "w4"]))
    running = [c for c in claims if c]
    assert len(running) == 2
    assert [c["device"] for c in sorted(running, key=lambda c: c["created"])] == ["192.0.2.1", "192.0.2.2"]
    for c in running:
        store.finish(c["id"], c["worker"], "succeeded")
    third = store.claim("third")
    store.finish(third["id"], "third", "failed")
    assert store.claim("blocked") is None
    # Manually completing the failed device lets the next wave start.
    store.act(third["id"], "complete", "jason", "inspected device")
    fourth = store.claim("fourth")
    assert fourth["device"] == "192.0.2.4"
    store.finish(fourth["id"], "fourth", "succeeded")
    assert store.batch(result["id"])["status"] == "completed"


@pytest.mark.parametrize(
    "action,reported,final",
    [
        ("complete", "recovery_required", "manually_completed"),
        ("fail", "recovery_required", "failed"),
        ("cancel", "cancelled", "cancelled"),
        ("cancel", "failed", "cancelled"),
    ],
)
def test_an_action_on_a_running_job_waits_for_the_worker_then_releases(store, action, reported, final):
    j = store.submit({"device": "one"}, "one")
    store.claim("w")
    store.reserve(j["id"], "w", ["cluster"])
    assert store.act(j["id"], action, "jason", "manual inspection")["status"] == "running"
    with pytest.raises(CancelRequested):
        store.checkpoint(j["id"], "w")
    # Complete and fail are the operator's verdict, whatever the worker reports when it stops.
    store.finish(j["id"], "w", reported)
    job = store.get(j["id"])
    assert job["status"] == final and not job["lock_held"]
    assert job["result"]["operator_action"]["action"] == action
    assert store.submit({"device": "one"}, "one") and store.claim("next")


def test_a_cancel_that_leaves_the_device_mid_change_keeps_it_held(store):
    j = store.submit({"device": "one"}, "one")
    store.claim("w")
    store.act(j["id"], "cancel", "jason", "stop the change")
    # The worker stopped after a reboot it could not verify: the device stays held for inspection.
    store.finish(j["id"], "w", "recovery_required")
    job = store.get(j["id"])
    assert job["status"] == "recovery_required" and job["lock_held"]
    assert job["result"]["operator_action"]["action"] == "cancel"
    store.submit({"device": "one"}, "one")
    assert store.claim("next") is None
    job = store.act(j["id"], "fail", "jason", "inspected, left on the old image")
    assert job["status"] == "failed" and not job["lock_held"]
    assert store.claim("next")


@pytest.mark.parametrize(
    "status,action,final",
    [
        ("recovery_required", "complete", "manually_completed"),
        ("recovery_required", "fail", "failed"),
        ("recovery_required", "cancel", "cancelled"),
        ("failed", "complete", "manually_completed"),
        ("queued", "fail", "failed"),
    ],
)
def test_an_action_on_a_stopped_job_ends_it_now_and_releases(store, status, action, final):
    j = store.submit({"device": "one"}, "one")
    store.claim("w")
    store.reserve(j["id"], "w", ["cluster"])
    if status != "queued":
        store.finish(j["id"], "w", status)
    else:
        with store.connect() as db:
            db.execute("UPDATE jobs SET status='queued',worker=NULL WHERE id=?", (j["id"],))
    job = store.act(j["id"], action, "jason", "inspected the device")
    assert job["status"] == final and not job["lock_held"]
    assert job["result"]["operator_action"] | {"at": None} == {
        "action": action,
        "operator": "jason",
        "reason": "inspected the device",
        "status_before": status,
        "at": None,
    }
    assert any(e["step"] == "operator_action" for e in store.events(j["id"]))


def test_finished_jobs_refuse_actions_and_cancel_needs_no_reason(store):
    j = store.submit({"device": "one"}, "one")
    store.claim("w")
    store.finish(j["id"], "w", "succeeded")
    for action in ("complete", "fail", "cancel"):
        with pytest.raises(Conflict):
            store.act(j["id"], action, "jason", "too late now")
    queued = store.submit({"device": "two"}, "two")
    assert store.act(queued["id"], "cancel")["status"] == "cancelled"
    with pytest.raises(Conflict, match="not cancellable"):
        store.act(queued["id"], "cancel")
    # A failed job stays failed when failed again.
    failed = store.submit({"device": "three"}, "three")
    store.claim("w3")
    store.finish(failed["id"], "w3", "failed")
    assert store.act(failed["id"], "fail", "jason", "confirming failure")["status"] == "failed"


def test_completing_at_a_gate_finishes_the_remaining_steps_without_reboot_or_install(settings, store):
    fake = FakeDevice()
    original = fake.reboot

    def reboot(volume):
        original(volume)
        fake.snap["asm_ready"] = False

    fake.reboot = reboot
    job, fake = execute(settings, store, reboot_options(drain=True, validation_timeout=0), fake)
    assert job["status"] == "needs_review", job
    assert not fake.addresses["/Common/192.0.2.20"]
    assert store.act(job["id"], "complete", "jason", "verified manually")["status"] == "queued"
    # A second click while it resumes changes nothing.
    assert store.act(job["id"], "complete", "jason", "verified manually")["status"] == "queued"
    clock = Clock()
    runner = Runner(settings, store, store.claim("continue"), "continue", fake, clock.sleep, clock.clock)
    runner.run()
    done = store.get(job["id"])
    assert done["status"] == "manually_completed" and not done["lock_held"]
    assert fake.reboots == ["HD1.2"]
    # The remaining step put the drained address back.
    assert fake.addresses["/Common/192.0.2.20"]
    assert done["result"]["manual_validations"][0]["operator"] == "jason"


@pytest.mark.parametrize("action,final", [("fail", "failed"), ("cancel", "cancelled")])
def test_failing_or_cancelling_at_a_gate_ends_now_and_leaves_the_device(settings, store, action, final):
    fake = FakeDevice()
    fake.snap["asm_ready"] = False
    job, fake = execute(settings, store, reboot_options(drain=True, validation_timeout=0), fake)
    assert job["status"] == "needs_review"
    done = store.act(job["id"], action, "jason", "device is not healthy")
    assert done["status"] == final and not done["lock_held"]
    assert done["validation_gates"][-1]["state"] == "closed"
    # Traffic stays drained: nothing more is done to a device that failed validation.
    assert not fake.addresses["/Common/192.0.2.20"]
    assert store.claim("nobody") is None


def test_volume_auto_select_and_always_copy(settings, store, image):
    job, fake = execute(settings, store, reboot_options(target_volume=None, install=True, images=[image]))
    assert job["status"] == "succeeded", job
    assert job["result"]["target_volume"] == "HD1.2"
    assert not fake.installs
    assert len([c for c, _ in fake.ssh.commands if c.startswith("cpcfg")]) == 1


def test_volume_create_preserves_active(settings, store, image):
    fake = FakeDevice()
    fake.v.pop("HD1.2")
    job, _ = execute(
        settings,
        store,
        {"install": True, "images": [image], "allowed_source_versions": ["16.1.5"], "ucs_unencrypted": True},
        fake,
    )
    assert job["status"] == "succeeded", job
    assert fake.installs == [("BIGIP.iso", "HD1.2", True)]
    assert fake.active()["volume"] == "HD1.1"


def test_cancel_after_install_waits_and_never_reboots(settings, store, image):
    fake = FakeDevice()
    fake.v["HD1.2"]["version"] = "old"
    original = fake.install

    def install(*args):
        original(*args)
        job = store.list()[0]
        store.act(job["id"], "cancel")

    fake.install = install
    job, _ = execute(settings, store, reboot_options(install=True, images=[image]), fake)
    assert job["status"] == "cancelled", job
    assert fake.installs and not fake.reboots


def test_validation_deadline_covers_collection(settings, store):
    from netops_executor.models import JobRequest
    from netops_executor.store import NeedsReview

    fake = FakeDevice()
    request = JobRequest(device="lab", validation_timeout=1)
    store.submit(request.model_dump(), "lab")
    job = store.claim("w")
    clock = Clock()
    runner = Runner(settings, store, job, "w", fake, clock.sleep, clock.clock)
    runner.topology = fake.topology()
    before = fake.snapshot()

    def stalled_snapshot():
        clock.sleep(2)
        runner.guard()
        return before

    fake.snapshot = stalled_snapshot
    with pytest.raises(NeedsReview):
        runner.postvalidate(before, request)
    assert store.get(job["id"])["status"] == "needs_review"
    assert runner.io_deadline is None


def test_legacy_device_reservations_survive_api_upgrade(settings, store):
    old = store.submit({"device": "lab"}, "device:lab")
    store.claim("legacy")
    store.finish(old["id"], "legacy", "recovery_required")
    client = TestClient(create_app(settings), headers={"Authorization": "Bearer " + settings.token})
    queued = client.post("/api/v1/jobs", json={"device": "192.0.2.10"}).json()
    assert queued["lock_key"] == "device:lab"
    assert store.claim("new") is None
    peer = store.submit({"device": "peer"}, "device:peer")
    store.claim("peer")
    assert not store.reserve(peer["id"], "peer", ["ha:pair", "device:lab", "device:peer"])


def waves(store, name):
    batch = Batch(
        name=name,
        waves=[
            {"wave": 1, "upgrade_at_a_time": 2, "ips": ["192.0.2.1", "192.0.2.2", "192.0.2.3"]},
            {"wave": 2, "upgrade_at_a_time": 1, "ips": ["192.0.2.4"]},
        ],
    )
    result = store.create_batch(batch, name, lambda ip: "endpoint:" + ip)
    held, running = store.claim("w1"), store.claim("w2")
    with pytest.raises(NeedsReview):
        store.open_gate(held["id"], "w1", "post_validation", {"critical": ["review"]}, {})
    return result["id"], held, running


def test_failing_a_batch_fails_started_jobs_and_cancels_the_rest(store):
    batch, held, running = waves(store, "fail")
    closed = store.batch_action(batch, "fail", "jason", "maintenance window over")
    statuses = [j["status"] for j in closed["jobs"]]
    # The running job stops at its next safe point; nothing else will run.
    assert statuses == ["failed", "running", "cancelled", "cancelled"]
    assert closed["status"] == "closing"
    assert closed["closed"] | {"at": None} == {
        "action": "fail",
        "operator": "jason",
        "reason": "maintenance window over",
        "at": None,
    }
    assert store.claim("idle") is None
    with pytest.raises(CancelRequested):
        store.checkpoint(running["id"], "w2")
    store.finish(running["id"], "w2", "succeeded")
    done = store.batch(batch)
    assert done["status"] == "failed"
    assert [j["status"] for j in done["jobs"]] == ["failed", "failed", "cancelled", "cancelled"]
    assert all(not store.get(j["id"])["lock_held"] for j in done["jobs"])
    # Repeating the same action is harmless; a different one is refused.
    assert store.batch_action(batch, "fail", "jason", "maintenance window over")["status"] == "failed"
    with pytest.raises(Conflict, match="already closed with fail"):
        store.batch_action(batch, "complete", "jason", "changed my mind")


def test_completing_a_batch_finishes_held_jobs_and_cancels_the_rest(store):
    batch, held, running = waves(store, "complete")
    closed = store.batch_action(batch, "complete", "jason", "verified by hand")
    assert [j["status"] for j in closed["jobs"]] == ["queued", "running", "cancelled", "cancelled"]
    assert closed["status"] == "closing"
    # The held job resumes to finish its remaining steps; the running one finishes as completed.
    resumed = store.claim("w3")
    assert resumed["id"] == held["id"]
    store.finish(running["id"], "w2", "recovery_required")
    store.finish(resumed["id"], "w3", "completed_with_warnings")
    done = store.batch(batch)
    assert done["status"] == "manually_completed"
    assert [j["status"] for j in done["jobs"]] == [
        "manually_completed",
        "manually_completed",
        "cancelled",
        "cancelled",
    ]
    assert store.claim("idle") is None


def test_batch_actions_over_the_api(settings):
    app = create_app(settings)
    c = TestClient(app)
    c.headers["Authorization"] = "Bearer " + settings.token
    batch, held, running = waves(app.state.store, "api")
    url = "/api/v1/upgrade-batches/" + batch
    assert c.post(url + "/fail", json={"operator": "jason"}).status_code == 422
    assert c.post("/api/v1/upgrade-batches/missing/cancel").status_code == 404
    response = c.post(url + "/cancel")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "closing" and body["closed"]["action"] == "cancel"
    assert [j["status"] for j in body["jobs"]] == ["cancelled", "running", "cancelled", "cancelled"]
    assert c.post(url + "/complete", json={"operator": "jason", "reason": "too late"}).status_code == 409
    app.state.store.finish(running["id"], "w2", "failed")
    assert c.get(url).json()["status"] == "cancelled"


def test_a_manually_completed_job_accepts_its_later_gates_too(store):
    job = store.submit({"device": "one"}, "one")
    store.claim("w1")
    with pytest.raises(NeedsReview):
        store.open_gate(job["id"], "w1", "validate_system", {"critical": ["reload reason"]}, {})
    store.act(job["id"], "complete", "jason", "checked by hand")
    store.claim("w2")
    with pytest.raises(NeedsReview):
        store.open_gate(job["id"], "w2", "validate_traffic", {"critical": ["LLDP neighbor missing"]}, {})
    resumed = store.get(job["id"])
    assert resumed["status"] == "queued"
    assert [g["state"] for g in resumed["validation_gates"]] == ["pending", "pending"]
    assert any(
        e["step"] == "validation_gate_accepted" and e["data"]["automatic"] for e in store.events(job["id"])
    )
    store.claim("w3")
    store.finish(job["id"], "w3", "completed_with_warnings")
    assert store.get(job["id"])["status"] == "manually_completed"
