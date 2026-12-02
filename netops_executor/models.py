from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

Name = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$")]
Version = Annotated[str, Field(pattern=r"^\d+(?:\.\d+){1,5}$")]
Volume = Annotated[str, Field(pattern=r"^(?:HD|MD)\d+\.\d+$")]
# Worker queues in default claim order: operator-initiated work, firmware upgrades, then recurring
# bulk work, which workers take whenever the other two queues are empty.
QUEUES = ("priority", "upgrade", "scheduled")
# Worker pools: the queue a worker claims from first. Scheduled work has no pool of its own.
POOLS = ("priority", "upgrade")
Queue = Literal["priority", "upgrade", "scheduled"]
# One address, without a display name: letters, digits and the usual local-part symbols, then a
# dotted domain. Excludes spaces, commas, angle brackets and line breaks, so no header injection.
Email = Annotated[
    str,
    Field(
        pattern=r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$",
        max_length=254,
    ),
]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScheduledRequest(Model):
    start_at: AwareDatetime | None = Field(
        default=None,
        description="Earliest start (ISO 8601 with Z or a UTC offset). Omitted, null or past means eligible immediately; normal queue and resource limits still apply.",
        examples=["2026-11-01T02:00:00Z"],
    )
    latest_start_at: AwareDatetime | None = Field(
        default=None,
        description="Latest allowed start, inclusive (ISO 8601 with timezone). An unstarted queued job past this time becomes expired. Does not interrupt a started job or its manual-validation continuation.",
        examples=["2026-11-01T04:00:00Z"],
    )
    queue: Queue | None = Field(
        default=None,
        examples=["priority"],
        description="Worker queue. priority: operator-initiated work that must not wait behind bulk jobs; scheduled: recurring bulk work; upgrade: firmware upgrades. Priority and upgrade pool workers claim from their own queue first, then the other, then scheduled. Omitted: upgrades and upgrade batches use upgrade, rollbacks and password rotations use priority, all other jobs use scheduled.",
    )
    notify_email: list[Email] | None = Field(
        default=None,
        min_length=1,
        max_length=20,
        examples=[["netops@example.com"]],
        description="Addresses that receive an HTML report when the job finishes (or, on a batch, one report when the whole batch has finished or stopped). One address or a list. Requires the executor's SMTP settings.",
    )

    @field_validator("notify_email", mode="before")
    @classmethod
    def email_list(cls, value):
        return [value] if isinstance(value, str) else value

    @field_validator("notify_email")
    @classmethod
    def unique_emails(cls, value):
        return list(dict.fromkeys(value)) if value is not None else None

    @field_validator("start_at", "latest_start_at", mode="before")
    @classmethod
    def explicit_timestamp(cls, value):
        if value is not None and not isinstance(value, datetime):
            if not isinstance(value, str) or "T" not in value.upper():
                raise ValueError("use an ISO 8601 timestamp with time and timezone")
        return value

    @field_validator("start_at", "latest_start_at")
    @classmethod
    def utc_timestamp(cls, value):
        try:
            return value.astimezone(timezone.utc) if value is not None else None
        except (OverflowError, ValueError):
            raise ValueError("timestamp is outside the supported UTC range") from None

    @field_serializer("start_at", "latest_start_at")
    def serialize_timestamp(self, value):
        return value.isoformat().replace("+00:00", "Z") if value is not None else None

    @model_validator(mode="after")
    def ordered_window(self):
        if (
            self.start_at is not None
            and self.latest_start_at is not None
            and self.start_at > self.latest_start_at
        ):
            raise ValueError("latest_start_at must be at or after start_at")
        return self


class UpgradeRequest(ScheduledRequest):
    """Fields every device upgrade takes, whatever the platform."""

    stabilization_seconds: int = Field(
        default=120,
        ge=0,
        le=7200,
        description="Seconds to wait once an upgrade has passed validation, before the job completes, so "
        "the network can stabilize before the next device starts. The job keeps its device locks while it "
        "waits, so a batch's next device waits too. A PAN-OS HA pair also waits this long between its two "
        "members. 0 skips the wait. Preloads (stage_only) and devices already on the target do not wait. "
        "Cancelling the job during the wait ends it early; the job keeps its outcome.",
    )

    def device_steps(self):
        raise NotImplementedError

    def stabilizes(self):
        """Whether a successful job of this request changes what the device runs."""
        return not self.stage_only

    def plan(self):
        """The platform's steps, then the stabilization wait when the upgrade changes the device."""
        steps = self.device_steps()
        if self.stabilization_seconds and self.stabilizes():
            steps = steps + ["stabilization_wait"]
        return steps


class Image(Model):
    name: Name
    sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    version: Version
    build: Version
    kind: Literal["image", "hotfix"] = "image"
    source_url: str | None = Field(default=None, max_length=4096)


class ValidationPolicy(Model):
    noncritical_differences: Literal["warn", "require_review"] = "warn"
    on_timeout: Literal["needs_review", "fail"] = "needs_review"
    consecutive_passes: int = Field(default=2, ge=1, le=10)
    settling_seconds: int = Field(default=30, ge=0, le=3600)
    # None: on for reboot jobs. True: required (rejected without reboot). False: off.
    waf_request_check: bool | None = Field(
        default=None,
        description="After restoring traffic, require one ASM request logged after the reboot. Default: on for reboot jobs on active units with WAF policies.",
    )
    ltm_min_unchanged_percent: float = Field(default=100, ge=0, le=100)
    waf_min_unchanged_percent: float = Field(default=100, ge=0, le=100)


class HAPolicy(Model):
    allow_active_first: bool = True
    require_healthy_peer: Literal[True] = True
    sync_after_upgrade: bool = True


class StandaloneDrain(Model):
    enabled: bool = True
    remaining_connections: int | None = Field(default=None, ge=0)
    reduction_percent: float | None = Field(default=None, ge=0, le=100)
    plateau_percent: float | None = Field(
        default=None,
        gt=0,
        le=100,
        description="Also drained when connections fall less than this percent over one plateau window",
    )
    plateau_window_seconds: int = Field(default=60, ge=5, le=3600)
    timeout_seconds: int = Field(default=600, ge=0, le=86400)
    reboot_on_timeout: bool = False


class AdminPasswordPolicy(Model):
    credential_profile: Name | None = None
    remediate: bool = True
    before: bool = True
    after: bool = True

    @model_validator(mode="after")
    def enabled_stage(self):
        if not self.before and not self.after:
            raise ValueError("admin password policy requires at least one check stage")
        return self


class JobRequest(UpgradeRequest):
    device: str = Field(min_length=1, max_length=253)
    credential_profiles: list[Name] | None = Field(default=None, min_length=1, max_length=10)
    ucs_credential: Name | None = None
    admin_password: AdminPasswordPolicy | None = None
    validation_policy: ValidationPolicy = Field(default_factory=ValidationPolicy)
    ha_policy: HAPolicy = Field(default_factory=HAPolicy)
    standalone_drain: StandaloneDrain | None = None
    approved_models: list[str] = Field(default_factory=list)
    license_check_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    minimum_free_bytes: int = Field(default=1500000000, ge=0)
    clean_old_images: bool = Field(
        default=False,
        description="When the image filesystem is short of space, delete catalogued old installers, "
        "excluding the requested images and the base image a requested hotfix needs.",
    )
    stage_only: bool = Field(
        default=False,
        description="Preload: upload and verify the images ahead of the window. Reads version and disk only; no UCS, HA or traffic gates, install or reboot, and the HA peer is not reserved.",
    )
    transfer: bool = False
    images_on_device: bool = False
    images: list[Image] = Field(default_factory=list, max_length=10)
    create_ucs: bool = False
    ucs_unencrypted: bool = False
    backup_directory: str | None = Field(default=None, max_length=240)
    install: bool = False
    target_volume: Volume | None = None
    allowed_source_versions: list[Version] = Field(default_factory=list, max_length=100)
    expected_version: Version | None = None
    expected_build: Version | None = None
    reboot: bool = False
    drain: bool = False
    drain_connections: int | None = Field(default=None, ge=0)
    drain_percent: float | None = Field(default=None, ge=0, le=100)
    drain_plateau_percent: float | None = Field(default=None, gt=0, le=100)
    drain_plateau_window: int = Field(default=60, ge=5, le=3600)
    drain_timeout: int = Field(default=300, ge=0, le=86400)
    reboot_on_drain_timeout: bool = False
    install_timeout: int = Field(default=3600, ge=60, le=86400)
    reboot_timeout: int = Field(default=900, ge=60, le=7200)
    validation_timeout: int = Field(default=600, ge=0, le=86400)

    @model_validator(mode="after")
    def coherent(self):
        if self.standalone_drain and self.standalone_drain.enabled:
            d = self.standalone_drain
            self.drain = True
            self.drain_connections, self.drain_percent = d.remaining_connections, d.reduction_percent
            self.drain_timeout, self.reboot_on_drain_timeout = d.timeout_seconds, d.reboot_on_timeout
            self.drain_plateau_percent, self.drain_plateau_window = (
                d.plateau_percent,
                d.plateau_window_seconds,
            )
        if self.backup_directory is not None:
            p = PurePosixPath(self.backup_directory)
            if p.is_absolute() or ".." in p.parts or not p.parts:
                raise ValueError("backup_directory must be a relative directory under BACKUP_ROOT")
        if self.drain_connections is not None and self.drain_percent is not None:
            raise ValueError("choose a connection count or a percent to drain, not both")
        if (
            self.drain_connections is not None
            or self.drain_percent is not None
            or self.drain_plateau_percent is not None
        ):
            self.drain = True
        if self.validation_policy.waf_request_check and not self.reboot:
            raise ValueError("WAF request validation requires reboot")
        if self.drain and not self.reboot:
            raise ValueError("drain requires reboot")
        if self.reboot_on_drain_timeout and not self.drain:
            raise ValueError("reboot_on_drain_timeout requires drain")
        if self.stage_only:
            busy = [
                key
                for key in ("install", "reboot", "drain", "create_ucs", "ucs_unencrypted", "images_on_device")
                if getattr(self, key)
            ]
            if (
                busy
                or self.backup_directory
                or self.admin_password
                or self.validation_policy.waf_request_check
            ):
                raise ValueError(
                    "stage_only only uploads and verifies images; remove "
                    + ", ".join(busy or ["backup/admin/WAF options"])
                )
            if not self.images:
                raise ValueError("stage_only requires images")
            self.transfer = True
        if self.images_on_device and self.transfer:
            raise ValueError("images_on_device conflicts with transfer")
        if (self.install or self.transfer) and not self.images:
            raise ValueError("install and transfer require images with SHA-256, version and build")
        if len({i.name for i in self.images}) != len(self.images):
            raise ValueError("image names must be unique")
        if self.install and self.hotfix_only and not self.allowed_source_versions:
            # An engineering hotfix applies to the release it was built for: by default, only
            # a device already running that release is patched.
            self.allowed_source_versions = sorted({i.version for i in self.images})
        if self.install or self.reboot:
            if not self.allowed_source_versions:
                raise ValueError("install/reboot require allowed_source_versions")
        if self.install:
            final = self.images[-1]
            if self.expected_version and self.expected_version != final.version:
                raise ValueError("expected_version must match final image")
            if self.expected_build and self.expected_build != final.build:
                raise ValueError("expected_build must match final image")
            self.expected_version, self.expected_build = final.version, final.build
        if self.reboot and (not self.expected_version or not self.expected_build):
            raise ValueError("reboot requires expected_version and expected_build")
        return self

    @property
    def hotfix_only(self):
        """Only hotfixes (such as an engineering hotfix): BIG-IP builds the new volume from the
        matching base image already in /shared/images."""
        return bool(self.images) and all(i.kind == "hotfix" for i in self.images)

    def stabilizes(self):
        # Only a reboot changes what a BIG-IP runs; an install fills a spare volume.
        return self.reboot and not self.stage_only

    def device_steps(self):
        if self.stage_only:
            return ["preload_checks", "transfer", "verify_images"]
        steps = ["prevalidate"]
        if self.admin_password and self.admin_password.before:
            steps += ["verify_admin_password_before"]
        if self.create_ucs or self.ucs_unencrypted or self.backup_directory or self.install or self.reboot:
            steps += ["save_config", "create_ucs", "copy_ucs"]
        if self.transfer or (self.install and not self.images_on_device):
            steps += ["transfer"]
        if self.install:
            steps += ["verify_images", "install"]
        if self.reboot:
            steps += ["ha_failover_if_active"]
        if self.drain:
            steps += ["drain_standalone"]
        if self.install or self.reboot:
            steps += ["copy_config"]
        if self.reboot:
            steps += ["reboot", "postvalidate", "restore_virtual_addresses"]
        else:
            steps += ["postvalidate_no_reboot"]
        if self.admin_password and self.admin_password.after:
            steps += ["verify_admin_password_after"]
        return steps


class RollbackRequest(ScheduledRequest):
    worker_stopped: bool = False
    reboot_timeout: int = Field(default=900, ge=60, le=7200)
    validation_timeout: int = Field(default=600, ge=0, le=86400)


class RecoveryResolution(Model):
    worker_stopped: Literal[True]
    device_inspected: Literal[True]
    note: str = Field(min_length=10, max_length=1000)
