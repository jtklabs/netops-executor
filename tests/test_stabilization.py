"""stabilization_seconds: an upgrade holds its device for a while before the next one starts."""

import pytest
from conftest import Clock, FakeDevice
from test_engine import reboot_options
from test_panos import TARGET, FakeFirewall, pair, submit
from test_panos import panorama as panorama_fixture

from netops_executor.engine import Runner
from netops_executor.eos_models import EosUpgradeRequest
from netops_executor.fortigate_models import FortigateUpgradeRequest
from netops_executor.ios_models import IosUpgradeRequest
from netops_executor.iosxe_models import IosxeUpgradeRequest
from netops_executor.models import JobRequest, UpgradeRequest
from netops_executor.opengear_models import OpengearUpgradeRequest
from netops_executor.panos_engine import PanosRunner
from netops_executor.panos_models import PanosBatch, PanosUpgradeRequest

panorama = panorama_fixture

MODELS = (
    JobRequest,
    EosUpgradeRequest,
    FortigateUpgradeRequest,
    IosUpgradeRequest,
    IosxeUpgradeRequest,
    OpengearUpgradeRequest,
    PanosUpgradeRequest,
)


class Watch(Clock):
    """A test clock that can act while the job is in its stabilization wait."""

    def __init__(self, store, job_id, during=None):
        self.now, self.store, self.job_id, self.during = 0, store, job_id, during
        self.waited = 0

    def sleep(self, seconds):
        if self.store.get(self.job_id)["result"].get("progress", {}).get("step") == "stabilization":
            self.waited += seconds
            if self.during:
                self.during()
                self.during = None
        super().sleep(seconds)


def work(settings, store, during=None, worker="w"):
    job = store.claim(worker)
    clock = Watch(store, job["id"], during)
    PanosRunner(settings, store, job, worker, sleep=clock.sleep, clock=clock.clock).run()
    return store.get(job["id"]), clock


def events(store, job):
    return [e["step"] for e in store.events(job["id"], 0, 5000)]


def test_every_upgrade_type_takes_the_flag_with_a_two_minute_default():
    for model in MODELS:
        assert issubclass(model, UpgradeRequest)
        field = model.model_fields["stabilization_seconds"]
        assert field.default == 120, model.__name__
        assert "stabilization_seconds" in model.model_json_schema()["properties"]


def test_the_wait_ends_the_plan_unless_nothing_changes():
    request = {"serial": "0079510001", "target_version": TARGET, "allowed_source_versions": ["10.2.9-h1"]}
    assert PanosUpgradeRequest(**request).plan()[-1] == "stabilization_wait"
    assert "stabilization_wait" not in PanosUpgradeRequest(**request, stabilization_seconds=0).plan()
    assert "stabilization_wait" not in PanosUpgradeRequest(**request, stage_only=True).plan()
    with pytest.raises(ValueError):
        PanosUpgradeRequest(**request, stabilization_seconds=-1)
    with pytest.raises(ValueError):
        PanosUpgradeRequest(**request, stabilization_seconds=7201)
    # A BIG-IP changes what it runs only when it reboots.
    assert JobRequest(device="lab", **reboot_options()).plan()[-1] == "stabilization_wait"
    no_reboot = JobRequest(
        device="lab", allowed_source_versions=["16.1.5"], create_ucs=True, ucs_unencrypted=True
    )
    assert "stabilization_wait" not in no_reboot.plan()


def test_an_upgrade_waits_before_completing_and_a_batch_does_not_move_on(settings, store, panorama):
    panorama.add(FakeFirewall("0079510001"), FakeFirewall("0079510002"))
    batch = PanosBatch(
        name="change",
        defaults={"target_version": TARGET, "allowed_source_versions": ["10.2.9-h1"], "tech_support": False},
        waves=[{"wave": 1, "upgrade_at_a_time": 1, "serials": ["0079510001", "0079510002"]}],
    )
    store.create_batch(batch, None, lambda serial: "panos:" + serial, kind="panos_upgrade")
    claims = []
    first, clock = work(settings, store, during=lambda: claims.append(store.claim("w2")))
    assert first["status"] == "succeeded", first["result"]
    # While the first firewall stabilized, the second could not start.
    assert claims == [None]
    assert clock.waited == 120
    record = first["result"]["stabilization"]
    assert record["seconds"] == 120 and "cut_short" not in record and record["ends_at"]
    steps = events(store, first)
    assert steps.index("stabilization_started") > steps.index("step_completed")
    assert steps.index("stabilization_completed") < steps.index("completed")
    second, _ = work(settings, store, worker="w2")
    assert second["device"] == "0079510002" and second["status"] == "succeeded"


def test_the_payload_sets_the_wait_and_zero_turns_it_off(settings, store, panorama):
    panorama.add(FakeFirewall("0079510001"))
    submit(store, "0079510001", tech_support=False, stabilization_seconds=600)
    job, clock = work(settings, store)
    assert clock.waited == 600 and job["result"]["stabilization"]["seconds"] == 600
    panorama.firewalls["0079510001"].version = "10.2.9-h1"
    submit(store, "0079510001", tech_support=False, stabilization_seconds=0)
    job, clock = work(settings, store)
    assert job["status"] == "succeeded" and clock.waited == 0 and "stabilization" not in job["result"]


@pytest.mark.parametrize("options", [{"stage_only": True}, {}])
def test_nothing_to_wait_for_without_a_change(settings, store, panorama, options):
    fw = panorama.add(FakeFirewall("0079510001", version=TARGET if not options else "10.2.9-h1"))
    submit(store, fw.serial, tech_support=False, **options)
    job, clock = work(settings, store)
    assert job["status"] == "succeeded", job["result"]
    assert clock.waited == 0 and "stabilization" not in job["result"]


def test_cancelling_during_the_wait_ends_it_and_keeps_the_outcome(settings, store, panorama):
    panorama.add(FakeFirewall("0079510001"))
    job = submit(store, "0079510001", tech_support=False)
    job, clock = work(settings, store, during=lambda: store.act(job["id"], "cancel"))
    assert job["status"] == "succeeded", job["result"]
    assert job["result"]["stabilization"]["cut_short"] == "cancel requested"
    assert job["result"]["validated_version"] == TARGET and clock.waited < 120


def test_an_ha_pair_also_waits_between_its_members(settings, store, panorama):
    a, b = pair(panorama)
    submit(store, a.serial, tech_support=False)
    job, clock = work(settings, store)
    assert job["status"] == "succeeded", job["result"]
    done = job["result"]["completed_steps"]
    first, second = (item["serial"] for item in job["result"]["upgrade_plan"])
    wait = done.index("stabilize_before:" + second)
    assert done[wait - 1] == "validate_traffic:" + first
    assert done[wait + 1].endswith(":" + second)
    assert clock.waited == 240  # between the members, and before the job completes


def f5(settings, store, payload, device=None):
    store.submit(JobRequest(device="lab", **payload).model_dump(), "device:lab")
    job = store.claim("worker")
    clock = Watch(store, job["id"])
    Runner(settings, store, job, "worker", device or FakeDevice(), clock.sleep, clock.clock).run()
    return store.get(job["id"]), clock


def test_f5_waits_after_a_reboot_but_not_after_an_install_alone(settings, store, image):
    job, clock = f5(settings, store, reboot_options(stabilization_seconds=300))
    assert job["status"] == "succeeded", job["result"]
    assert job["result"]["stabilization"]["seconds"] == 300 and clock.waited == 300
    job, clock = f5(
        settings,
        store,
        {
            "install": True,
            "images": [image],
            "target_volume": "HD1.2",
            "allowed_source_versions": ["16.1.5"],
            "ucs_unencrypted": True,
        },
    )
    assert job["status"] == "succeeded" and "stabilization" not in job["result"] and clock.waited == 0
