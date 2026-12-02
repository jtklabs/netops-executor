"""The AWS calls behind aws_drain, checked against botocore's own service models by its Stubber."""

import pytest
from botocore.stub import Stubber

from netops_executor.aws_elb import Aws, AwsError, capacity, cross_zone, load_balancer, target

CREDENTIALS = {
    "access_key_id": "ASIAEXAMPLEKEY000001",
    "secret_access_key": "example-secret-access-key",
    "session_token": "example-session-token",
}
GROUP = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/fw-gwlb/0123456789abcdef"
NLB = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/net/fw-nlb/0123456789abcdef"


@pytest.fixture
def aws():
    client = Aws(CREDENTIALS, "us-east-1")
    stubs = {name: Stubber(getattr(client, name)) for name in ("sts", "ec2", "elb")}
    for stub in stubs.values():
        stub.activate()
    yield client, stubs
    for stub in stubs.values():
        stub.assert_no_pending_responses()


def test_identity_and_interface_lookup(aws):
    client, stubs = aws
    stubs["sts"].add_response(
        "get_caller_identity",
        {
            "Account": "111122223333",
            "Arn": "arn:aws:sts::111122223333:assumed-role/netops/job",
            "UserId": "x",
        },
        {},
    )
    assert client.identity()["arn"].endswith("assumed-role/netops/job")
    stubs["ec2"].add_response(
        "describe_network_interfaces",
        {
            "NetworkInterfaces": [
                {
                    "NetworkInterfaceId": "eni-0a1b2c3d4e5f60718",
                    "Attachment": {"InstanceId": "i-0123456789abcdef0"},
                    "AvailabilityZone": "us-east-1a",
                    "VpcId": "vpc-0a1b2c3d",
                    "PrivateIpAddresses": [
                        {"PrivateIpAddress": "10.0.1.10"},
                        {"PrivateIpAddress": "10.0.1.11"},
                    ],
                }
            ]
        },
        {
            "Filters": [
                {"Name": "addresses.private-ip-address", "Values": ["10.0.0.5", "10.0.1.10"]},
                {"Name": "vpc-id", "Values": ["vpc-0a1b2c3d"]},
            ]
        },
    )
    [eni] = client.interfaces(addresses=["10.0.1.10", "10.0.0.5"], vpc_ids=["vpc-0a1b2c3d"])
    assert eni == {
        "id": "eni-0a1b2c3d4e5f60718",
        "instance_id": "i-0123456789abcdef0",
        "zone": "us-east-1a",
        "vpc": "vpc-0a1b2c3d",
        "addresses": ["10.0.1.10", "10.0.1.11"],
    }
    stubs["ec2"].add_response(
        "describe_instances",
        {
            "Reservations": [
                {
                    "Instances": [
                        {"InstanceId": "i-0123456789abcdef0", "Placement": {"AvailabilityZone": "us-east-1b"}}
                    ]
                }
            ]
        },
        {"Filters": [{"Name": "instance-id", "Values": ["i-0123456789abcdef0"]}]},
    )
    assert client.instance_zones(["i-0123456789abcdef0"]) == {"i-0123456789abcdef0": "us-east-1b"}


def test_target_groups_page_and_health_reads_states(aws):
    client, stubs = aws
    stubs["elb"].add_response(
        "describe_target_groups",
        {
            "TargetGroups": [
                {
                    "TargetGroupArn": GROUP,
                    "TargetGroupName": "fw-gwlb",
                    "TargetType": "ip",
                    "Protocol": "GENEVE",
                    "Port": 6081,
                    "VpcId": "vpc-0a1b2c3d",
                    "LoadBalancerArns": [NLB],
                }
            ],
            "NextMarker": "page-2",
        },
        {},
    )
    stubs["elb"].add_response("describe_target_groups", {"TargetGroups": []}, {"Marker": "page-2"})
    [group] = client.target_groups()
    assert group["type"] == "ip" and group["load_balancers"] == [
        {"arn": NLB, "name": "fw-nlb", "type": "network"}
    ]
    stubs["elb"].add_response(
        "describe_target_health",
        {
            "TargetHealthDescriptions": [
                {
                    "Target": {"Id": "10.0.1.10", "Port": 6081, "AvailabilityZone": "us-east-1a"},
                    "TargetHealth": {"State": "healthy"},
                },
                {
                    "Target": {"Id": "10.0.2.10", "Port": 6081},
                    "TargetHealth": {"State": "draining", "Reason": "Target.DeregistrationInProgress"},
                },
            ]
        },
        {"TargetGroupArn": GROUP},
    )
    assert client.health(GROUP) == [
        {"id": "10.0.1.10", "port": 6081, "zone": "us-east-1a", "state": "healthy", "reason": None},
        {
            "id": "10.0.2.10",
            "port": 6081,
            "zone": None,
            "state": "draining",
            "reason": "Target.DeregistrationInProgress",
        },
    ]


def test_deregister_and_register_send_the_same_targets(aws):
    client, stubs = aws
    audited = []
    client.audit = audited.append
    ip = target({"id": "10.0.1.10", "port": 6081, "zone": "us-east-1a"}, "ip")
    instance = target({"id": "i-0123456789abcdef0", "port": 443, "zone": "us-east-1a"}, "instance")
    # An instance target never carries a zone; RegisterTargets refuses one.
    assert instance == {"Id": "i-0123456789abcdef0", "Port": 443}
    for action in ("deregister_targets", "register_targets"):
        stubs["elb"].add_response(action, {}, {"TargetGroupArn": GROUP, "Targets": [ip, instance]})
    client.deregister(GROUP, [ip, instance])
    client.register(GROUP, [ip, instance])
    assert [a["action"] for a in audited] == ["elbv2:DeregisterTargets", "elbv2:RegisterTargets"]


def test_errors_name_the_call_and_never_the_credentials(aws):
    client, stubs = aws
    stubs["elb"].add_client_error(
        "deregister_targets",
        service_error_code="ExpiredToken",
        service_message="The security token included in the request is expired",
    )
    with pytest.raises(AwsError) as error:
        client.deregister(GROUP, [{"Id": "10.0.1.10", "Port": 6081}])
    assert "deregister_targets in us-east-1 failed (ExpiredToken" in str(error.value)
    assert not any(str(v) in str(error.value) for v in CREDENTIALS.values())


def test_attributes_and_cross_zone(aws):
    client, stubs = aws
    stubs["elb"].add_response(
        "describe_target_group_attributes",
        {
            "Attributes": [
                {"Key": "deregistration_delay.timeout_seconds", "Value": "300"},
                {"Key": "load_balancing.cross_zone.enabled", "Value": "use_load_balancer_configuration"},
            ]
        },
        {"TargetGroupArn": GROUP},
    )
    stubs["elb"].add_response(
        "describe_load_balancer_attributes",
        {"Attributes": [{"Key": "load_balancing.cross_zone.enabled", "Value": "false"}]},
        {"LoadBalancerArn": NLB},
    )
    group, balancer = client.group_attributes(GROUP), client.balancer_attributes(NLB)
    assert group["deregistration_delay.timeout_seconds"] == "300"
    assert cross_zone(group, balancer, "network") is False
    assert cross_zone(group, {}, "application") is True
    assert cross_zone({"load_balancing.cross_zone.enabled": "true"}, balancer, "network") is True


def test_capacity_counts_healthy_targets_left_behind():
    ours = [{"id": "a", "zone": "us-east-1a", "state": "healthy"}]
    others = [
        {"id": "b", "zone": "us-east-1b", "state": "healthy"},
        {"id": "c", "zone": "us-east-1a", "state": "unhealthy"},
    ]
    assert capacity(ours, others, 1, zones_isolated=False) == []
    assert capacity(ours, others, 2, zones_isolated=False) == [
        "1 other healthy targets remain; at least 2 required"
    ]
    # Without cross-zone balancing us-east-1a would have nothing healthy left.
    assert "remain in us-east-1a" in capacity(ours, others, 1, zones_isolated=True)[0]
    assert capacity(ours, others, 0, zones_isolated=True) == []
    assert "zone is unknown" in capacity([{"id": "a", "state": "healthy"}], others, 1, True)[0]


def test_load_balancer_names_come_from_the_arn():
    assert load_balancer(NLB.replace("/net/", "/gwy/"))["type"] == "gateway"
    assert load_balancer(NLB.replace("/net/", "/app/"))["type"] == "application"
