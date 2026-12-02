"""Collect a PAN-OS firewall's tech support file, generated on and downloaded from the firewall.

Panorama cannot export a managed firewall's tech support file (target=<serial> is refused), so the
file always comes from the firewall's own management API. Panorama is used, read-only, only to
look up the firewall's management address when the request does not give one.
"""

from .config import under
from .panos import PanosError
from .panos_engine import PanosRunner
from .panos_models import PanosTechSupportRequest

HINT = (
    "; give an HTTP credential profile for the firewall (firewall_credential_profiles, or a profile whose "
    "targets name its serial or address)"
)


class PanosTechSupportRunner(PanosRunner):
    model = PanosTechSupportRequest

    def setup(self):
        self.request = self.model.model_validate(self.job["request"])
        if self.request.address is None:
            self.open_panorama()

    # Reading a file changes nothing on the firewall: a failure or cancel leaves nothing to restore.
    def unsafe(self):
        return False

    def restore_service(self):
        pass

    def warnings(self):
        return False

    def upgrade(self):
        # StepRunner.run() calls upgrade(); this job only reads.
        self.setup()
        self.result["plan"] = self.request.plan()
        steps = [("locate", self.locate), ("verify", self.verify), ("collect", self.collect)]
        self.result.setdefault("progress", {})["steps_total"] = len(steps)
        for key, action in steps:
            self.step(key, action)

    def locate(self):
        r = self.request
        if r.address:
            address, source = r.address, "request"
        else:
            entry = self.panorama.device(r.serial)
            if entry is None:
                raise PanosError(r.serial + " is not managed by Panorama " + r.panorama + "; set address")
            address, source = entry.get("address", ""), "panorama"
            if not address:
                raise PanosError("Panorama reports no management address for " + r.serial + "; set address")
            # Panorama was only the address book; nothing else goes through it.
            self.panorama.close()
        self.member(r.serial)["address"] = address
        self.result["firewall"] = {"serial": r.serial, "address": address, "address_source": source}
        self.event("firewall_located", serial=r.serial, address=address, source=source)

    def verify(self):
        r = self.request
        address = self.member(r.serial)["address"]
        try:
            info = self.direct(r.serial).system_info()
        except PanosError as exc:
            raise PanosError(
                "could not reach " + r.serial + " directly at " + address + " (" + str(exc) + ")" + HINT
            ) from None
        if info["serial"] and info["serial"] != r.serial:
            raise PanosError(address + " answers as serial " + info["serial"] + ", not " + r.serial)
        self.result["firewall"].update(
            hostname=info["hostname"], model=info["model"], version=info["sw_version"]
        )
        self.event("firewall_verified", serial=r.serial, address=address, version=info["sw_version"])

    def collect(self):
        r, serial = self.request, self.request.serial
        directory = under(self.settings.backup_root, r.backup_directory or "panos/" + serial)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / (self.job["id"] + "-" + serial + "-techsupport.tgz")
        started = self.clock()

        def wait(seconds):
            elapsed = round(self.clock() - started)
            self.report("tech_support", serial, elapsed_seconds=elapsed, status="generating on the firewall")
            self.checkpoint()
            self.wait(seconds)

        def downloading():
            self.report("tech_support", serial, force=True, status="downloading from the firewall")

        self.event("tech_support_started", serial=serial)
        try:
            size = self.direct(serial).tech_support(
                path, r.tech_support_timeout, wait, self.clock, downloading=downloading
            )
        except BaseException:
            path.unlink(missing_ok=True)  # never keep a partial download, even on cancel
            raise
        self.artifact(serial, "tech_support", path)
        item = self.result["artifacts"][-1]
        self.result["tech_support"] = {
            "name": item["name"],
            "bytes": size,
            "sha256": item["sha256"],
            "download": "/api/v1/jobs/" + self.job["id"] + "/artifacts/" + item["name"],
        }
