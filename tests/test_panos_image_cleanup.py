"""clean_old_images: delete PAN-OS images a firewall no longer needs, keeping a way back."""

import pytest
from test_panos import TARGET, FakeFirewall, executor_image, pair, run
from test_panos import panorama as panorama_fixture

from netops_executor.panos_engine import old_images
from netops_executor.panos_models import PanosUpgradeRequest

OLD = ("9.1.0", "10.1.6", "10.2.4", "11.2.0")
panorama = panorama_fixture


def cluttered(serial="0079510001", version="10.2.9-h1"):
    """Old releases downloaded over the years, plus this release's base image."""
    fw = FakeFirewall(serial, version=version)
    fw.software = {v: True for v in (*OLD, "10.2.0", "10.2.9-h1", "11.1.0")} | {TARGET: False}
    fw.bases = {"10.2.0", "11.1.0"}
    return fw


def events(store, job):
    return [e["step"] for e in store.events(job["id"], 0, 5000)]


def test_old_images_go_before_staging_and_the_way_back_stays(settings, store, panorama):
    fw = panorama.add(cluttered())
    job = run(settings, store, fw.serial, tech_support=False, clean_old_images=True)
    assert job["status"] == "succeeded", job["result"]
    cleanup = job["result"]["members"][fw.serial]["image_cleanup"]
    assert cleanup["deleted"] == list(OLD) and cleanup["not_deleted"] == {}
    assert cleanup["kept"] == {
        "10.2.0": "base image of the running release",
        "10.2.9-h1": "running",
        "11.1.0": "staged by this job",
    }
    # Deleted before the new image was copied, which also frees the space for it.
    assert fw.writes == [*("delete " + v for v in OLD), "install " + TARGET, "restart"]
    steps = events(store, job)
    assert steps.index("image_cleanup_completed") < steps.index("software_upload_started")
    assert job["result"]["mutations"][: len(OLD)] == ["image_delete"] * len(OLD)
    # 11.1.0 was already on the firewall, so only the target was copied.
    assert panorama.writes == ["upload PanOS_3200-11.1.6-h3 0079510001"]
    assert {v for v, d in fw.software.items() if d} == {"10.2.0", "10.2.9-h1", "11.1.0", TARGET}


def test_cleanup_is_off_unless_asked_for(settings, store, panorama):
    fw = panorama.add(cluttered())
    job = run(settings, store, fw.serial, tech_support=False)
    assert job["status"] == "succeeded", job["result"]
    assert not any(w.startswith("delete") for w in fw.writes)
    assert "image_cleanup" not in job["result"]["members"][fw.serial]
    assert (
        "clean_old_images"
        not in PanosUpgradeRequest(
            serial=fw.serial, target_version=TARGET, allowed_source_versions=["10.2.9-h1"]
        ).plan()
    )


def test_a_refused_delete_is_reported_and_the_upgrade_carries_on(settings, store, panorama):
    fw = panorama.add(cluttered())
    fw.refuse_delete = {"10.1.6": "image is in use"}
    job = run(settings, store, fw.serial, tech_support=False, clean_old_images=True)
    assert job["status"] == "completed_with_warnings", job["result"]
    cleanup = job["result"]["members"][fw.serial]["image_cleanup"]
    assert cleanup["not_deleted"] == {"10.1.6": "image is in use"}
    assert cleanup["deleted"] == ["9.1.0", "10.2.4", "11.2.0"]
    assert job["result"]["validated_version"] == TARGET


def test_a_firewall_already_on_the_target_is_cleaned_without_an_upgrade(settings, store, panorama):
    # A preload of the version a firewall already runs is a cleanup on its own.
    fw = panorama.add(cluttered(version=TARGET))
    fw.software[TARGET] = True
    job = run(settings, store, fw.serial, tech_support=False, clean_old_images=True, stage_only=True)
    assert job["status"] == "succeeded", job["result"]
    cleanup = job["result"]["members"][fw.serial]["image_cleanup"]
    # Running 11.1.6-h3: its base 11.1.0 stays; 10.2.x is now old.
    assert cleanup["kept"] == {"11.1.0": "base image of the running release", TARGET: "running"}
    assert cleanup["deleted"] == ["9.1.0", "10.1.6", "10.2.0", "10.2.4", "10.2.9-h1", "11.2.0"]
    assert not any(w.startswith(("install", "restart")) for w in fw.writes)
    assert panorama.writes == []


def test_both_members_of_a_pair_are_cleaned(settings, store, panorama):
    a, b = pair(panorama)
    for fw in (a, b):
        fw.software = {v: True for v in ("10.1.6", "10.2.9-h1")} | {TARGET: False}
    job = run(settings, store, a.serial, tech_support=False, clean_old_images=True)
    assert job["status"] == "succeeded", job["result"]
    for fw in (a, b):
        assert job["result"]["members"][fw.serial]["image_cleanup"]["deleted"] == ["10.1.6"]
        assert "delete 10.1.6" in fw.writes


def test_update_server_source_cleans_before_downloading(settings, store, panorama):
    fw = panorama.add(cluttered())
    fw.internet = True
    job = run(
        settings, store, fw.serial, software_source="update_server", tech_support=False, clean_old_images=True
    )
    assert job["status"] == "succeeded", job["result"]
    assert fw.writes[: len(OLD)] == ["delete " + v for v in OLD]
    assert fw.writes[len(OLD)] == "download " + TARGET


def test_executor_source_keeps_the_target_base_it_does_not_bring(settings, store, panorama):
    # Only the target image is supplied; the install needs the 11.1.0 base already on the firewall.
    fw = panorama.add(cluttered())
    image = executor_image(settings, store)
    job = run(
        settings,
        store,
        fw.serial,
        software_source="executor",
        images=[image],
        tech_support=False,
        clean_old_images=True,
    )
    assert job["status"] == "succeeded", job["result"]
    cleanup = job["result"]["members"][fw.serial]["image_cleanup"]
    assert cleanup["kept"]["11.1.0"] == "base image of the target release"
    assert cleanup["deleted"] == list(OLD)
    assert fw.writes[len(OLD)] == "import PanOS_3200-" + TARGET


def test_without_a_software_listing_nothing_is_deleted(settings, store, panorama):
    fw = panorama.add(cluttered())
    fw.update_info = False
    job = run(settings, store, fw.serial, tech_support=False, clean_old_images=True)
    assert job["status"] == "completed_with_warnings", job["result"]
    assert "no update information" in job["result"]["members"][fw.serial]["image_cleanup"]["skipped"]
    assert not any(w.startswith("delete") for w in fw.writes)
    assert job["result"]["validated_version"] == TARGET


@pytest.mark.parametrize(
    "listing,kept,old",
    [
        # No Base flags: the lowest downloaded release of the running feature release stands in.
        (
            {"10.2.4": {}, "10.2.6": {}, "10.2.9-h1": {"current": True}},
            {"10.2.4": "base image of the running release", "10.2.9-h1": "running"},
            ["10.2.6"],
        ),
        # A flagged base that is not downloaded keeps nothing else in its place.
        (
            {"10.2.0": {"base": True, "downloaded": False}, "10.2.4": {}, "10.2.9-h1": {"current": True}},
            {"10.2.9-h1": "running"},
            ["10.2.4"],
        ),
    ],
)
def test_base_image_choice(listing, kept, old):
    listing = {v: {"downloaded": True, **e} for v, e in listing.items()}
    assert old_images(listing, "10.2.9-h1", set(), "10.2.9-h1") == (kept, old)


def test_the_target_release_base_stays_even_when_another_source_stages_nothing():
    listing = {
        v: {"downloaded": True, "current": v == "10.2.9-h1"} for v in ("11.1.2", "11.1.4", "10.2.9-h1")
    }
    kept, old = old_images(listing, "10.2.9-h1", {TARGET}, TARGET)
    assert kept["11.1.2"] == "base image of the target release" and old == ["11.1.4"]


@pytest.mark.parametrize("platform", ["f5", "iosxe", "panos"])
def test_every_platform_takes_the_same_flag_and_its_earlier_name(platform):
    from netops_executor.iosxe_models import IosxeUpgradeRequest
    from netops_executor.models import JobRequest

    model, required, earlier, default = {
        "f5": (JobRequest, {"device": "lab", "allowed_source_versions": ["16.1.5"]}, "cleanup_images", False),
        "iosxe": (
            IosxeUpgradeRequest,
            {
                "device": "192.0.2.41",
                "target_version": "17.12.6",
                "allowed_source_versions": ["17.9.5"],
                "image": {"name": "cat9k_iosxe.17.12.06.SPA.bin", "sha256": "0" * 64},
            },
            "remove_inactive",
            True,
        ),
        "panos": (
            PanosUpgradeRequest,
            {"serial": "0079510001", "target_version": TARGET, "allowed_source_versions": ["10.2.9-h1"]},
            None,
            False,
        ),
    }[platform]
    assert model.model_validate(required).clean_old_images is default
    for name in filter(None, ("clean_old_images", earlier)):
        request = model.model_validate({**required, name: not default})
        assert request.clean_old_images is not default
        # Stored and echoed under the one name.
        dumped = request.model_dump(mode="json")
        assert dumped["clean_old_images"] is not default and (earlier is None or earlier not in dumped)
        assert model.model_validate(dumped).clean_old_images is not default
    assert "clean_old_images" in model.model_json_schema()["properties"]
