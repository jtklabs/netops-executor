"""Amazon Elastic Load Balancing targets for draining a firewall: discovery, deregistration, health.

A job's AWS credentials are its own temporary keys. They stay in this process's memory: they are
never logged, written to disk with the job or returned. Discovery uses only read-only calls
(sts:GetCallerIdentity, ec2:DescribeNetworkInterfaces, ec2:DescribeInstances and the elasticloadbalancing
Describe* calls); the only changes are elasticloadbalancing:DeregisterTargets and RegisterTargets for
the targets found.
"""

import ipaddress

HEALTHY = "healthy"
# A target in these states is not registered for new traffic: never deregistered, never restored.
GONE = ("draining", "unused")
LOAD_BALANCER_TYPES = {"app": "application", "net": "network", "gwy": "gateway"}


class AwsError(Exception):
    pass


def chunks(items, size):
    items = list(items)
    return [items[i : i + size] for i in range(0, len(items), size)]


def is_address(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def load_balancer(arn):
    """Name and type from an ARN such as ...:loadbalancer/net/fw-nlb/0123456789abcdef."""
    parts = arn.split(":", 5)[-1].split("/")
    if len(parts) == 4 and parts[0] == "loadbalancer":
        return {"arn": arn, "name": parts[2], "type": LOAD_BALANCER_TYPES.get(parts[1], parts[1])}
    return {"arn": arn, "name": arn, "type": "unknown"}


def cross_zone(group_attributes, balancer_attributes, balancer_type):
    """Whether the load balancer sends a zone's traffic to targets in other zones."""
    value = group_attributes.get("load_balancing.cross_zone.enabled", "use_load_balancer_configuration")
    if value in ("true", "false"):
        return value == "true"
    if balancer_type == "application":
        return True  # always on at the load balancer level for ALBs
    return balancer_attributes.get("load_balancing.cross_zone.enabled", "false") == "true"


def target(entry, group_type):
    """The TargetDescription to deregister or register again: the same Id and Port, plus the zone
    for an IP target (required for one outside the VPC, accepted for one inside it)."""
    item = {"Id": entry["id"]}
    if entry.get("port") is not None:
        item["Port"] = entry["port"]
    if group_type == "ip" and entry.get("zone"):
        item["AvailabilityZone"] = entry["zone"]
    return item


def capacity(ours, others, minimum, zones_isolated):
    """Problems if deregistering ours would leave fewer than minimum healthy targets.

    Without cross-zone load balancing each zone is served only by its own targets, so the minimum
    applies to every zone one of ours is in; a zone that cannot be determined is a problem.
    """
    if minimum <= 0:
        return []
    healthy = [t for t in others if t["state"] == HEALTHY]
    if not zones_isolated:
        if len(healthy) < minimum:
            return [f"{len(healthy)} other healthy targets remain; at least {minimum} required"]
        return []
    problems = []
    for zone in sorted({t.get("zone") or "" for t in ours}):
        if not zone:
            problems.append("cross-zone load balancing is off and a target's zone is unknown")
            continue
        remaining = sum(t.get("zone") == zone for t in healthy)
        if remaining < minimum:
            problems.append(
                f"cross-zone load balancing is off and {remaining} other healthy targets remain in "
                f"{zone}; at least {minimum} required"
            )
    return problems


class Aws:
    """One region, one set of credentials. Every failure is an AwsError naming the call."""

    def __init__(self, credentials, region, audit=None, clients=None):
        self.region = region
        self.audit = audit or (lambda _: None)
        if clients is None:
            try:
                import boto3
                from botocore.config import Config
            except ImportError:
                raise AwsError("aws_drain needs boto3; install the executor's requirements.lock") from None
            session = boto3.session.Session(
                aws_access_key_id=credentials["access_key_id"],
                aws_secret_access_key=credentials["secret_access_key"],
                aws_session_token=credentials.get("session_token"),
                region_name=region,
            )
            config = Config(
                retries={"mode": "standard", "max_attempts": 5},
                connect_timeout=10,
                read_timeout=30,
                user_agent_extra="netops-executor",
            )
            clients = {name: session.client(name, config=config) for name in ("sts", "ec2", "elbv2")}
        self.sts, self.ec2, self.elb = clients["sts"], clients["ec2"], clients["elbv2"]

    def failure(self, action, exc):
        response = getattr(exc, "response", None)
        if isinstance(response, dict):
            error = response.get("Error", {})
            detail = error.get("Code", "error") + ": " + str(error.get("Message", ""))[:300]
        else:
            detail = type(exc).__name__ + ": " + str(exc)[:300]
        return AwsError(f"AWS {action} in {self.region} failed ({detail})")

    def call(self, client, action, **params):
        try:
            return getattr(client, action)(**params)
        except Exception as exc:
            raise self.failure(action, exc) from None

    def pages(self, client, action, key, **params):
        try:
            return [item for page in client.get_paginator(action).paginate(**params) for item in page[key]]
        except Exception as exc:
            raise self.failure(action, exc) from None

    def identity(self):
        result = self.call(self.sts, "get_caller_identity")
        return {"account": result["Account"], "arn": result["Arn"]}

    def interfaces(self, addresses=(), instance_ids=(), vpc_ids=()):
        """Network interfaces carrying any of these private addresses or attached to these instances."""
        found = {}
        for name, values in (
            ("addresses.private-ip-address", sorted(set(addresses))),
            ("attachment.instance-id", sorted(set(instance_ids))),
        ):
            for chunk in chunks(values, 100):
                filters = [{"Name": name, "Values": chunk}]
                if vpc_ids:
                    filters.append({"Name": "vpc-id", "Values": sorted(vpc_ids)})
                for eni in self.pages(
                    self.ec2, "describe_network_interfaces", "NetworkInterfaces", Filters=filters
                ):
                    found[eni["NetworkInterfaceId"]] = {
                        "id": eni["NetworkInterfaceId"],
                        "instance_id": (eni.get("Attachment") or {}).get("InstanceId"),
                        "zone": eni.get("AvailabilityZone"),
                        "vpc": eni.get("VpcId"),
                        "addresses": [
                            a["PrivateIpAddress"]
                            for a in eni.get("PrivateIpAddresses", [])
                            if a.get("PrivateIpAddress")
                        ]
                        + [a["Ipv6Address"] for a in eni.get("Ipv6Addresses", []) if a.get("Ipv6Address")],
                    }
        return sorted(found.values(), key=lambda e: e["id"])

    def instance_zones(self, instance_ids):
        zones = {}
        for chunk in chunks(sorted(set(instance_ids)), 100):
            for reservation in self.pages(
                self.ec2,
                "describe_instances",
                "Reservations",
                Filters=[{"Name": "instance-id", "Values": chunk}],
            ):
                for instance in reservation.get("Instances", []):
                    zones[instance["InstanceId"]] = instance.get("Placement", {}).get("AvailabilityZone")
        return zones

    def target_groups(self, arns=()):
        groups = []
        for params in [{"TargetGroupArns": c} for c in chunks(sorted(arns), 20)] if arns else [{}]:
            groups += self.pages(self.elb, "describe_target_groups", "TargetGroups", **params)
        return [
            {
                "arn": g["TargetGroupArn"],
                "name": g["TargetGroupName"],
                "type": g.get("TargetType", "instance"),
                "protocol": g.get("Protocol"),
                "port": g.get("Port"),
                "vpc": g.get("VpcId"),
                "load_balancers": [load_balancer(a) for a in g.get("LoadBalancerArns", [])],
            }
            for g in groups
        ]

    def health(self, group_arn):
        result = self.call(self.elb, "describe_target_health", TargetGroupArn=group_arn)
        return [
            {
                "id": d["Target"]["Id"],
                "port": d["Target"].get("Port"),
                "zone": d["Target"].get("AvailabilityZone"),
                "state": d.get("TargetHealth", {}).get("State", "unknown"),
                "reason": d.get("TargetHealth", {}).get("Reason"),
            }
            for d in result.get("TargetHealthDescriptions", [])
        ]

    def group_attributes(self, group_arn):
        result = self.call(self.elb, "describe_target_group_attributes", TargetGroupArn=group_arn)
        return {a["Key"]: a["Value"] for a in result.get("Attributes", [])}

    def balancer_attributes(self, balancer_arn):
        result = self.call(self.elb, "describe_load_balancer_attributes", LoadBalancerArn=balancer_arn)
        return {a["Key"]: a["Value"] for a in result.get("Attributes", [])}

    def deregister(self, group_arn, targets):
        self.audit({"action": "elbv2:DeregisterTargets", "region": self.region, "target_group": group_arn})
        self.call(self.elb, "deregister_targets", TargetGroupArn=group_arn, Targets=targets)

    def register(self, group_arn, targets):
        self.audit({"action": "elbv2:RegisterTargets", "region": self.region, "target_group": group_arn})
        self.call(self.elb, "register_targets", TargetGroupArn=group_arn, Targets=targets)
