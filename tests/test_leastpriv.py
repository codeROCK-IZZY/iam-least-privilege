from __future__ import annotations

import gzip
import json
from datetime import timedelta

import boto3
import pytest
from moto import mock_aws

from leastpriv import simulate
from leastpriv.aws_handler import handler
from leastpriv.cloudtrail import calls_from_event, calls_from_records
from leastpriv.generate import STRATEGIES, generalize_resource, generate
from leastpriv.policy import Policy, Statement, matches

ACC = simulate.ACCOUNT


def ev(source: str, name: str, params: dict, resources: list | None = None, error: str | None = None) -> dict:
    e = simulate._event("web-app", simulate.START, source, name, params, resources)
    if error:
        e["errorCode"] = error
    return e


@pytest.mark.parametrize(
    ("source", "name", "params", "action", "resource"),
    [
        ("s3", "ListObjects", {"bucketName": "b"}, "s3:ListBucket", "arn:aws:s3:::b"),
        ("s3", "ListObjectsV2", {"bucketName": "b"}, "s3:ListBucket", "arn:aws:s3:::b"),
        ("s3", "HeadObject", {"bucketName": "b", "key": "k/x"}, "s3:GetObject", "arn:aws:s3:::b/k/x"),
        ("s3", "CreateMultipartUpload", {"bucketName": "b", "key": "big"}, "s3:PutObject", "arn:aws:s3:::b/big"),
        ("lambda", "Invoke", {"functionName": "api"}, "lambda:InvokeFunction", f"arn:aws:lambda:{simulate.REGION}:{ACC}:function:api"),
        ("lambda", "UpdateFunctionCode20150331v2", {"functionName": "api"}, "lambda:UpdateFunctionCode", f"arn:aws:lambda:{simulate.REGION}:{ACC}:function:api"),
        ("sqs", "SendMessage", {"queueUrl": f"https://sqs.eu-west-1.amazonaws.com/{ACC}/q1"}, "sqs:SendMessage", f"arn:aws:sqs:{simulate.REGION}:{ACC}:q1"),
        ("dynamodb", "Query", {"tableName": "t", "indexName": "i"}, "dynamodb:Query", f"arn:aws:dynamodb:{simulate.REGION}:{ACC}:table/t/index/i"),
    ],
)
def test_cloudtrail_event_names_map_to_iam_actions(source: str, name: str, params: dict, action: str, resource: str) -> None:
    (call,) = calls_from_event(ev(source, name, params))
    assert (call.action, call.resource) == (action, resource)


def test_pass_role_is_inferred_from_lambda_configuration() -> None:
    calls = calls_from_event(ev("lambda", "UpdateFunctionConfiguration20150331v2", {"functionName": "api", "role": simulate.EXEC_ROLE}))
    assert ("iam:PassRole", simulate.EXEC_ROLE) in {(c.action, c.resource) for c in calls}


def test_copy_object_needs_read_on_source_and_write_on_destination() -> None:
    calls = calls_from_event(ev("s3", "CopyObject", {"bucketName": "dst", "key": "k", "x-amz-copy-source": "src/a/b"}))
    assert {(c.action, c.resource) for c in calls} == {("s3:GetObject", "arn:aws:s3:::src/a/b"), ("s3:PutObject", "arn:aws:s3:::dst/k")}


def test_denied_calls_are_not_evidence_of_need() -> None:
    e = ev("s3", "GetObject", {"bucketName": "secret", "key": "x"}, error="AccessDenied")
    calls = calls_from_event(e)
    assert calls[0].denied
    assert generate(calls).statements == ()


def test_evaluation_logic() -> None:
    p = Policy(
        (
            Statement("Allow", ("s3:Get*",), ("arn:aws:s3:::b/*",)),
            Statement("Deny", ("s3:GetObject",), ("arn:aws:s3:::b/private/*",)),
            Statement("Allow", (), ("*",), not_actions=("iam:*", "s3:*")),
        )
    )
    assert p.allows("S3:getobject", "arn:aws:s3:::b/public/x")  # actions are case-insensitive
    assert not p.allows("s3:GetObject", "arn:aws:s3:::B/public/x")  # resources are not
    assert not p.allows("s3:GetObject", "arn:aws:s3:::b/private/x")  # explicit deny wins
    assert p.allows("sqs:SendMessage", "arn:aws:sqs:eu-west-1:1:q")  # NotAction allow
    assert not p.allows("iam:PassRole", "arn:aws:iam::1:role/admin")
    assert matches("arn:aws:secretsmanager:*:secret:db-??????", "arn:aws:secretsmanager:x:secret:db-Ab12Cd")
    assert not matches("arn:aws:secretsmanager:*:secret:db-??????", "arn:aws:secretsmanager:x:secret:db-admin-Ab12Cd")


@pytest.mark.parametrize(
    ("arn", "general"),
    [
        ("arn:aws:s3:::raw/incoming/2026/09/01/a.json", "arn:aws:s3:::raw/incoming/*"),
        ("arn:aws:s3:::raw/top.json", "arn:aws:s3:::raw/*"),
        ("arn:aws:s3:::raw", "arn:aws:s3:::raw"),
        (f"arn:aws:dynamodb:eu-west-1:{ACC}:table/users/index/by-email", f"arn:aws:dynamodb:eu-west-1:{ACC}:table/users/index/*"),
        (f"arn:aws:secretsmanager:eu-west-1:{ACC}:secret:db-app-Xy12Ab", f"arn:aws:secretsmanager:eu-west-1:{ACC}:secret:db-app-??????"),
        (f"arn:aws:sqs:eu-west-1:{ACC}:billing", f"arn:aws:sqs:eu-west-1:{ACC}:billing"),
    ],
)
def test_generalize_resource(arn: str, general: str) -> None:
    assert generalize_resource(arn) == general


@pytest.mark.parametrize("strategy", STRATEGIES)
def test_generated_policy_allows_everything_it_was_built_from(strategy) -> None:  # type: ignore[no-untyped-def]
    calls = calls_from_records(simulate.trail(days=21, seed=3))
    for role in simulate.ROLES:
        mine = [c for c in calls if c.principal == simulate.role_arn(role)]
        policy = generate(mine, strategy)
        assert all(policy.allows(c.action, c.resource) for c in mine), role


def test_exact_policy_grants_nothing_unseen() -> None:
    calls = [c for c in calls_from_records(simulate.trail(days=10, seed=4)) if c.principal == simulate.role_arn("web-app")]
    policy = generate(calls, "exact")
    seen = {(c.action, c.resource) for c in calls}
    granted = {(a, r) for a, r in simulate.universe() if policy.allows(a, r)}
    assert granted <= seen


@mock_aws
def test_lambda_handler_writes_proposals_and_notifies(monkeypatch: pytest.MonkeyPatch) -> None:
    region = simulate.REGION
    s3 = boto3.client("s3", region_name=region)
    s3.create_bucket(Bucket="trail", CreateBucketConfiguration={"LocationConstraint": region})
    s3.create_bucket(Bucket="proposals", CreateBucketConfiguration={"LocationConstraint": region})
    topic = boto3.client("sns", region_name=region).create_topic(Name="t")["TopicArn"]
    iam = boto3.client("iam", region_name=region)
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    iam.create_role(RoleName="web-app", AssumeRolePolicyDocument=trust)
    iam.put_role_policy(RoleName="web-app", PolicyName="broad", PolicyDocument=json.dumps(simulate.CURRENT["web-app"].to_json()))

    now = simulate.START + timedelta(days=15)
    records = simulate.trail(days=14, seed=5)
    by_day: dict[str, list] = {}
    for r in records:
        by_day.setdefault(r["eventTime"][:10], []).append(r)
    account = boto3.client("sts", region_name=region).get_caller_identity()["Account"]
    for day, recs in by_day.items():
        for r in recs:
            r["recipientAccountId"] = account
        key = f"AWSLogs/{account}/CloudTrail/{region}/{day.replace('-', '/')}/log.json.gz"
        s3.put_object(Bucket="trail", Key=key, Body=gzip.compress(json.dumps({"Records": recs}).encode()))

    for k, v in {
        "TRAIL_BUCKET": "trail",
        "ACCOUNT_ID": account,
        "TRAIL_REGION": region,
        "PROPOSALS_BUCKET": "proposals",
        "TOPIC_ARN": topic,
        "ROLE_ARNS": f"{simulate.role_arn('web-app')},{simulate.role_arn('nobody')}",
        "DAYS": "14",
        "AWS_DEFAULT_REGION": region,
    }.items():
        monkeypatch.setenv(k, v)
    out = handler({}, None, now=now)
    web = out["roles"][simulate.role_arn("web-app")]
    assert web["calls"] > 1000
    assert web["removed"] > 0  # the broad wildcards go
    assert "skipped" in out["roles"][simulate.role_arn("nobody")]
    body = json.loads(s3.get_object(Bucket="proposals", Key=web["key"])["Body"].read())
    proposal = Policy.from_json(body["policy"])
    assert proposal.allows("dynamodb:Query", f"arn:aws:dynamodb:{region}:{account}:table/users")
    assert not proposal.allows("dynamodb:Scan", f"arn:aws:dynamodb:{region}:{account}:table/users")
