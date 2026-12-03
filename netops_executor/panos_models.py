"""PAN-OS firewall upgrades through Panorama: requests, policies and batches."""

import ipaddress
import json
import re
from pathlib import PurePosixPath
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, SecretStr, field_validator, model_validator

from .models import Model, Name, ScheduledRequest, UpgradeRequest

Serial = Annotated[str, Field(pattern=r"^[0-9A-Za-z]{6,32}$")]
PanosVersion = Annotated[str, Field(pattern=r"^\d{1,2}\.\d{1,2}\.\d{1,3}(?:-[a-z]{1,3}\d{1,4})?$")]


def feature_release(version):
    return ".".join(version.split(".")[:2])


def version_key(version):
    """Numeric ordering for PAN-OS versions such as 12.2.2-h1."""
    return tuple(int(n) for n in re.findall(r"\d+", version))


def within_window(batch, request):
    """Per-device windows may narrow the batch window but never widen it."""
    starts = [value for value in (batch.start_at, request.start_at) if value is not None]
    deadlines = [value for value in (batch.latest_start_at, request.latest_start_at) if value is not None]
    return type(request).model_validate(
        {
            **request.model_dump(),
            "start_at": max(starts) if starts else None,
            "latest_start_at": min(deadlines) if deadlines else None,
        }
    )


class PanosImage(Model):
    """A PanOS_<family>-<version> image the executor holds or downloads, verified by SHA-256."""

    name: Annotated[
        str, Field(pattern=r"^PanOS_[A-Za-z0-9]{1,16}-\d{1,2}\.\d{1,2}\.\d{1,3}(?:-[a-z]{1,3}\d{1,4})?$")
    ]
    sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    source_url: str | None = Field(
        default=None, max_length=4096, description="Optional HTTPS download source"
    )

    @field_validator("sha256", mode="before")
    @classmethod
    def lower(cls, value):
        return value.lower() if isinstance(value, str) else value

    @property
    def family(self):
        return self.name.split("_", 1)[1].split("-", 1)[0]

    @property
    def version(self):
        return self.name.split("-", 1)[1]


class PanosValidationPolicy(Model):
    noncritical_differences: Literal["warn", "require_review"] = "warn"
    on_timeout: Literal["needs_review", "fail"] = "needs_review"
    consecutive_passes: int = Field(default=2, ge=1, le=10)
    settling_seconds: int = Field(default=60, ge=0, le=3600)
    sample_interval_seconds: int = Field(default=15, ge=1, le=300)
    restore_required: bool = Field(
        default=True,
        description="Interfaces that were up, BGP peers that were Established and IPsec tunnels that were active must recover; false reports them as warnings.",
    )
    min_route_percent: float | None = Field(default=90, ge=0, le=100)
    min_session_percent: float | None = Field(default=None, ge=0, le=100)
    min_arp_percent: float | None = Field(default=None, ge=0, le=100)


class PanosHAPolicy(Model):
    upgrade_order: Literal["standby_first", "active_first"] = Field(
        default="standby_first",
        description="standby_first upgrades the passive (active/passive) or active-secondary (active/active) member first, validates it, then fails over to it.",
    )
    require_running_sync: bool = True
    disable_preemption: bool = Field(
        default=True,
        description="Before the first suspend, set preemptive no on members that have it enabled and commit; restore and commit after both members validate.",
    )
    after_reboot: Literal["validate_in_service", "suspend_until_validated"] = Field(
        default="validate_in_service",
        description="PAN-OS returns a suspended member to service when it reboots. validate_in_service validates it where it is and suspends it only if validation fails; suspend_until_validated suspends it again first.",
    )
    failback: bool = Field(
        default=True,
        description="When the member left carrying traffic fails validation after a failover, return traffic to the other member before stopping.",
    )


class F5Drain(Model):
    """Stop traffic reaching a firewall by disabling virtual addresses on its related F5.

    Disabled addresses fail the upstream load balancer's health checks (for example a GCP
    internal load balancer), so it stops sending traffic through this firewall.
    """

    device: str = Field(
        min_length=1, max_length=253, description="Related F5 BIG-IP inventory ID or management IP (SSH)"
    )
    credential_profiles: list[Name] | None = Field(default=None, min_length=1, max_length=10)
    addresses: list[str] = Field(
        default_factory=list,
        max_length=1000,
        description="Virtual addresses to drain, such as /Common/10.1.1.10; default every enabled address",
    )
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
    proceed_on_timeout: bool = Field(
        default=False, description="Upgrade even when connections stay above the threshold at timeout"
    )

    @model_validator(mode="after")
    def one_threshold(self):
        if self.remaining_connections is not None and self.reduction_percent is not None:
            raise ValueError("choose remaining_connections or reduction_percent, not both")
        self.addresses = ["/" + a.lstrip("/") for a in self.addresses]
        return self


AwsRegion = Annotated[str, Field(pattern=r"^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$")]
InstanceId = Annotated[str, Field(pattern=r"^i-[0-9a-f]{8,17}$")]
VpcId = Annotated[str, Field(pattern=r"^vpc-[0-9a-f]{8,17}$")]
LoadBalancerName = Annotated[str, Field(pattern=r"^[A-Za-z0-9-]{1,32}$")]
TargetGroupArn = Annotated[
    str,
    Field(
        pattern=r"^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:\d{12}:targetgroup/[A-Za-z0-9-]{1,32}/[0-9a-f]{16}$"
    ),
]


class AwsCredentials(Model):
    """Temporary AWS credentials for one job, such as the output of aws sts assume-role.

    Encrypted apart from the job's public request, never returned, and erased as soon as the job can
    no longer run or resume. They must stay valid until the firewall is registered again.
    """

    access_key_id: str = Field(pattern=r"^[A-Z0-9]{16,128}$")
    secret_access_key: SecretStr
    session_token: SecretStr = Field(description="Required: only temporary credentials are accepted")
    expiration: AwareDatetime | None = Field(
        default=None,
        description="When the credentials expire, as STS reports it. When given, the drain starts only if "
        "they last at least aws_drain.drain_seconds plus aws_drain.credential_margin_seconds longer.",
    )

    @model_validator(mode="after")
    def plausible(self):
        for name, value, limit in (
            ("secret_access_key", self.secret_access_key, 512),
            ("session_token", self.session_token, 8192),
        ):
            text = value.get_secret_value()
            if not text or len(text) > limit or any(c.isspace() or not c.isprintable() for c in text):
                raise ValueError(f"{name} must be 1-{limit} printable characters without spaces")
        return self

    def secret(self):
        """The bytes encrypted into the job's secret."""
        return json.dumps(
            {
                "access_key_id": self.access_key_id,
                "secret_access_key": self.secret_access_key.get_secret_value(),
                "session_token": self.session_token.get_secret_value(),
                "expiration": self.expiration.isoformat() if self.expiration else None,
            },
            sort_keys=True,
        ).encode()


class AwsDrain(Model):
    """Take a firewall out of the Amazon load balancers (Gateway, Network or Application) that send it
    traffic, for the upgrade.

    The job finds every target group in regions where the firewall is a target: as its EC2 instance
    (found from its management and interface addresses) or by those addresses. It deregisters exactly
    those targets, waits drain_seconds, and registers the same targets again once the upgraded
    firewall has validated. Then it waits for them to be healthy and, after balance_wait_seconds,
    checks that the firewall's active sessions are within session_tolerance_percent of its count
    just before the drain.
    """

    regions: list[AwsRegion] = Field(min_length=1, max_length=10, description="Regions to search")
    instance_ids: list[InstanceId] = Field(
        default_factory=list,
        max_length=10,
        description="The firewall's EC2 instance; default: the instance whose network interfaces carry the "
        "firewall's management or interface addresses",
    )
    target_addresses: list[str] = Field(
        default_factory=list,
        max_length=100,
        description="IP targets to drain in addition to those found, in any target group searched",
    )
    target_group_arns: list[TargetGroupArn] = Field(
        default_factory=list, max_length=100, description="Search only these target groups"
    )
    load_balancer_names: list[LoadBalancerName] = Field(
        default_factory=list,
        max_length=100,
        description="Search only target groups attached to these load balancers",
    )
    vpc_ids: list[VpcId] = Field(
        default_factory=list,
        max_length=20,
        description="Look the firewall's addresses up only in these VPCs (for overlapping address space)",
    )
    drain_seconds: int = Field(
        default=300,
        ge=0,
        le=86400,
        description="How long to wait after deregistering, for existing connections to finish, before "
        "the install. The target group's own deregistration delay still applies on the AWS side.",
    )
    min_healthy_remaining: int = Field(
        default=1,
        ge=0,
        le=1000,
        description="Refuse to drain when fewer other healthy targets would be left in a target group; "
        "per Availability Zone when cross-zone load balancing is off. 0 skips the check.",
    )
    healthy_timeout_seconds: int = Field(
        default=600,
        ge=30,
        le=7200,
        description="After registering again, how long the targets that were healthy before may take to "
        "be healthy again",
    )
    balance_wait_seconds: int = Field(
        default=300,
        ge=0,
        le=86400,
        description="After the targets are healthy, how long to wait before comparing the firewall's "
        "sessions with its count before the drain",
    )
    session_tolerance_percent: float = Field(
        default=25,
        gt=0,
        le=100,
        description="Balanced when the firewall's active sessions are within this percent (above or "
        "below) of its count just before the drain",
    )
    on_unbalanced: Literal["warn", "fail"] = Field(
        default="warn",
        description="warn completes the job with warnings. fail ends it as recovery_required: it keeps its "
        "locks, so a batch goes no further, until an operator resolves it. The firewall stays registered "
        "either way.",
    )
    credential_margin_seconds: int = Field(
        default=1800,
        ge=0,
        le=43200,
        description="With aws_credentials.expiration, the credentials must outlast drain_seconds by this "
        "much before the drain starts: time for the install, reboot and validation",
    )

    @model_validator(mode="after")
    def addresses(self):
        for address in self.target_addresses:
            try:
                ipaddress.ip_address(address)
            except ValueError:
                raise ValueError("target_addresses must be IP addresses") from None
        self.regions = list(dict.fromkeys(self.regions))
        return self


def merged(base, override):
    """Batch overrides merge into nested defaults, so a per-serial F5 address keeps shared thresholds."""
    result = dict(base)
    for key, value in override.items():
        result[key] = (
            merged(result[key], value)
            if isinstance(value, dict) and isinstance(result.get(key), dict)
            else value
        )
    return result


class PanosUpgradeRequest(UpgradeRequest):
    serial: Serial
    panorama: Name = Field(default="panorama", description="HTTP target ID of the managing Panorama")
    credential_profiles: list[Name] | None = Field(default=None, min_length=1, max_length=10)
    target_version: PanosVersion
    download_versions: list[PanosVersion] = Field(
        default_factory=list,
        max_length=5,
        description="Extra versions to download but not install, such as intermediate base images.",
    )
    auto_base_image: bool = Field(
        default=True,
        description="When changing feature release, first stage the lowest release of the target's feature release that the software source offers below the target (its base image). Without one, the target is installed directly.",
    )
    software_source: Literal["panorama", "executor", "update_server"] = Field(
        default="panorama",
        description="panorama pushes images from Panorama's software repository; executor uploads them from this remote straight to each firewall's management API (close to remote sites); update_server makes each firewall download its own.",
    )
    images: list[PanosImage] = Field(
        default_factory=list, max_length=20, description="Images for software_source executor, any families"
    )
    management_addresses: dict[str, str] = Field(
        default_factory=dict,
        description="Firewall management address per serial, for executor uploads and tech support files; "
        "default Panorama's ip-address",
    )
    firewall_credential_profiles: list[Name] | None = Field(
        default=None,
        min_length=1,
        max_length=10,
        description="HTTP API key profiles for the firewalls' own management API (executor uploads and tech "
        "support files); default profiles whose targets name the serial or address",
    )
    panorama_download: bool = Field(
        default=True,
        description="Let Panorama download a missing image from its update server; false requires the file already in Panorama's repository.",
    )
    software_family: str | None = Field(
        default=None,
        pattern=r"^[A-Za-z0-9]{1,16}$",
        description="Override the platform family Panorama reports, used in image filenames such as PanOS_3200-11.1.6-h3.",
    )
    allowed_source_versions: list[PanosVersion] = Field(min_length=1, max_length=200)
    approved_models: list[str] = Field(default_factory=list, max_length=100)
    clean_old_images: bool = Field(
        default=False,
        description="Delete downloaded PAN-OS images each firewall no longer needs before new ones are staged. "
        "Kept: the running image and its feature release's base image (so the firewall can go back), the "
        "target's base image, and the images this job stages. A firewall already on the target is cleaned "
        "the same way. A delete PAN-OS refuses is reported and the job completes with warnings.",
    )
    stage_only: bool = Field(
        default=False,
        description="Preload: stage images ahead of the maintenance window; no backups, install or reboot, and no traffic or HA-health gates.",
    )
    config_backup: bool = True
    tech_support: bool = Field(
        default=True,
        description="Save a tech support file from each member before changes. Panorama cannot export it for "
        "a managed firewall, so it is downloaded from the firewall's own management API: the executor needs "
        "HTTPS to each firewall and an HTTP credential profile for it (checked before any change). Set false "
        "when only Panorama is reachable, or set tech_support_best_effort.",
    )
    tech_support_best_effort: bool = Field(
        default=False,
        description="Try to save the tech support file, but if it cannot be collected, carry on with the "
        "upgrade: including a firewall the executor cannot reach directly: the job records why in result.tech_support_skipped and completes with warnings. False (the "
        "default) fails the job instead. No effect when tech_support is false.",
    )
    backup_directory: str | None = Field(default=None, max_length=240)
    validation_policy: PanosValidationPolicy = Field(default_factory=PanosValidationPolicy)
    ha_policy: PanosHAPolicy = Field(default_factory=PanosHAPolicy)
    f5_drain: F5Drain | None = Field(
        default=None, description="Drain the related F5 before installing; standalone firewalls only"
    )
    aws_drain: AwsDrain | None = Field(
        default=None,
        description="Deregister the firewall from the Amazon load balancer target groups it is in before "
        "installing, and register it again after it validates; standalone firewalls only. Needs "
        "aws_credentials.",
    )
    aws_credentials: AwsCredentials | None = Field(
        default=None,
        exclude=True,
        description="Temporary AWS credentials for aws_drain, for this job only: encrypted apart from the "
        "public request and erased when the job finishes",
    )
    job_wait_timeout: int = Field(default=600, ge=0, le=7200)
    tech_support_timeout: int = Field(default=1800, ge=60, le=7200)
    commit_timeout: int = Field(default=900, ge=60, le=7200)
    download_timeout: int = Field(default=3600, ge=60, le=14400)
    install_timeout: int = Field(default=3600, ge=60, le=14400)
    reboot_timeout: int = Field(default=2700, ge=300, le=7200)
    validation_timeout: int = Field(default=900, ge=0, le=86400)

    @model_validator(mode="after")
    def coherent(self):
        if self.backup_directory is not None:
            p = PurePosixPath(self.backup_directory)
            if p.is_absolute() or ".." in p.parts or not p.parts:
                raise ValueError("backup_directory must be a relative directory under BACKUP_ROOT")
        self.download_versions = [
            v for v in dict.fromkeys(self.download_versions) if v != self.target_version
        ]
        if len({i.name for i in self.images}) != len(self.images):
            raise ValueError("image names must be unique")
        if self.software_source == "executor" and not any(
            i.version == self.target_version for i in self.images
        ):
            raise ValueError("software_source executor requires an image of target_version")
        for address in self.management_addresses.values():
            if not re.fullmatch(r"[A-Za-z0-9:._-]{1,253}", address):
                raise ValueError("management_addresses values must be hostnames or IP addresses")
        if self.f5_drain and self.aws_drain:
            raise ValueError("choose f5_drain or aws_drain, not both")
        if self.aws_credentials and not self.aws_drain:
            raise ValueError("aws_credentials are only used by aws_drain")
        return self

    def drains_aws(self):
        return self.aws_drain is not None and not self.stage_only

    def device_steps(self):
        """Steps per member; an HA pair runs them for each member that is not on the target."""
        steps = (
            ["discover_ha"] + (["aws_discover_target_groups"] if self.drains_aws() else []) + ["prevalidate"]
        )
        if (self.config_backup or self.tech_support) and not self.stage_only:
            steps += ["backup"]
        if self.clean_old_images:
            steps += ["clean_old_images"]
        if self.software_source == "panorama":
            steps += ["panorama_repository", "upload_to_firewall"]
        elif self.software_source == "executor":
            steps += ["executor_image_cache", "upload_to_firewall_direct"]
        else:
            steps += ["software_check", "download"]
        if self.stage_only:
            return steps
        preemption = self.ha_policy.disable_preemption
        drain = self.f5_drain is not None
        aws = self.aws_drain is not None
        return (
            steps
            + (["ha_disable_preemption_and_commit"] if preemption else [])
            + (["f5_disable_virtual_addresses_and_drain"] if drain else [])
            + (["aws_deregister_targets_and_drain"] if aws else [])
            + [
                "ha_suspend_or_handoff_with_survivor_validation",
                "install",
                "reboot",
                "validate_system",
                "ha_functional",
                "validate_pair_or_traffic",
            ]
            + (["ha_restore_preemption_and_commit"] if preemption else [])
            + (["f5_restore_virtual_addresses", "validate_restored"] if drain else [])
            + (["aws_register_targets_and_wait_healthy", "aws_validate_traffic_balance"] if aws else [])
            + ["validate_final"]
        )


class PanosAwsCheckRequest(ScheduledRequest):
    """Check, without changing anything, what aws_drain would do for one standalone firewall.

    Takes the same serial, panorama, management_addresses, aws_drain and aws_credentials as an
    upgrade. Uses only read-only calls: it proves the credentials, the network path to AWS and the
    describe permissions, and reports the target groups and targets an upgrade would drain, the
    capacity check and how long the credentials have left. It cannot prove the DeregisterTargets
    and RegisterTargets permissions without using them.
    """

    serial: Serial
    panorama: Name = Field(default="panorama", description="HTTP target ID of the managing Panorama")
    credential_profiles: list[Name] | None = Field(default=None, min_length=1, max_length=10)
    management_addresses: dict[str, str] = Field(
        default_factory=dict,
        description="Firewall management address per serial; default Panorama's ip-address",
    )
    aws_drain: AwsDrain
    aws_credentials: AwsCredentials | None = Field(
        default=None,
        exclude=True,
        description="Required: temporary AWS credentials, encrypted for this job only and erased when it "
        "finishes",
    )

    @model_validator(mode="after")
    def coherent(self):
        for address in self.management_addresses.values():
            if not re.fullmatch(r"[A-Za-z0-9:._-]{1,253}", address):
                raise ValueError("management_addresses values must be hostnames or IP addresses")
        return self

    def plan(self):
        return [
            "confirm_firewall_in_panorama",
            "aws_identity_per_region",
            "aws_discover_target_groups",
            "check_capacity_credentials_and_ha",
        ]


class PanosTechSupportRequest(ScheduledRequest):
    """Generate a firewall's tech support file and download it from the firewall itself.

    Panorama cannot export a managed firewall's tech support file, so the file always comes from
    the firewall's own management API. Panorama is asked only for the firewall's management
    address, and only when address is not given.
    """

    serial: Serial = Field(description="The firewall's serial; the job checks the firewall answers with it")
    address: str | None = Field(
        default=None,
        description="Firewall management hostname or IP address. Default: the ip-address Panorama reports "
        "for the serial. When given, Panorama is not contacted at all.",
    )
    panorama: Name = Field(
        default="panorama", description="HTTP target ID of the Panorama to look the address up in"
    )
    credential_profiles: list[Name] | None = Field(
        default=None, min_length=1, max_length=10, description="Panorama API key profiles, for the lookup"
    )
    firewall_credential_profiles: list[Name] | None = Field(
        default=None,
        min_length=1,
        max_length=10,
        description="HTTP API key profiles for the firewall's own management API; default profiles whose "
        "targets name the serial or address",
    )
    backup_directory: str | None = Field(
        default=None,
        max_length=240,
        description="Directory under NETOPS_BACKUP_ROOT for the file; default panos/<serial>",
    )
    tech_support_timeout: int = Field(
        default=1800, ge=60, le=7200, description="Time allowed to generate and download the file"
    )

    @model_validator(mode="after")
    def coherent(self):
        if self.address is not None and not re.fullmatch(r"[A-Za-z0-9:._-]{1,253}", self.address):
            raise ValueError("address must be a hostname or IP address")
        if self.backup_directory is not None:
            p = PurePosixPath(self.backup_directory)
            if p.is_absolute() or ".." in p.parts or not p.parts:
                raise ValueError("backup_directory must be a relative directory under BACKUP_ROOT")
        return self

    def plan(self):
        return (["panorama_address_lookup"] if self.address is None else []) + [
            "connect_and_verify_serial",
            "generate_tech_support",
            "download_tech_support",
        ]


class PanosWave(Model):
    wave: int = Field(ge=1)
    upgrade_at_a_time: int = Field(default=1, ge=1, le=100)
    serials: list[Serial] = Field(min_length=1, max_length=1000)

    @property
    def members(self):
        return self.serials


class PanosBatch(ScheduledRequest):
    name: str = Field(min_length=1, max_length=160)
    defaults: dict = Field(default_factory=dict)
    overrides: dict[str, dict] = Field(default_factory=dict)
    waves: list[PanosWave] = Field(min_length=1, max_length=100)
    aws_credentials: AwsCredentials | None = Field(
        default=None,
        exclude=True,
        description="Temporary AWS credentials for every aws_drain in the batch: encrypted into each "
        "firewall's job, never stored with the batch, erased as each job finishes. They must stay valid "
        "until the batch's last firewall is registered again.",
    )

    @model_validator(mode="after")
    def valid(self):
        if "aws_credentials" in self.defaults or any("aws_credentials" in o for o in self.overrides.values()):
            # defaults and overrides are stored as sent; credentials never are.
            raise ValueError(
                "send aws_credentials at the top level of the batch, not in defaults or overrides"
            )
        numbers = [w.wave for w in self.waves]
        if numbers != sorted(set(numbers)):
            raise ValueError("waves must be unique and increasing")
        serials = [s for w in self.waves for s in w.serials]
        if len(serials) != len(set(serials)) or len(serials) > 1000:
            raise ValueError("batch must contain at most 1000 unique serials")
        if not set(self.overrides) <= set(serials):
            raise ValueError("overrides must reference serials in this batch")
        for serial in serials:
            self.request_for(serial)
        return self

    def request_for(self, serial):
        request = PanosUpgradeRequest.model_validate(
            {**merged(self.defaults, self.overrides.get(serial, {})), "serial": serial}
        )
        return within_window(self, request)
