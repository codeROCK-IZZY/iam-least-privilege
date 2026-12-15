"""Lambda entry point: once a week, read the last N days of CloudTrail logs from the trail's S3
bucket, generate a policy for each managed role, and write proposals for review.

It never changes a role. A proposal is a JSON policy plus a diff against the role's current
inline policy, written to the proposals bucket, with an SNS message saying what changed.
Applying it stays a human decision (or a pull request against the Terraform that owns the
role), because a policy that is 0% broken on the last 30 days can still break on day 31.

Environment:
    TRAIL_BUCKET      bucket CloudTrail delivers to
    TRAIL_PREFIX      prefix before AWSLogs/ (often empty)
    ACCOUNT_ID, TRAIL_REGION
    PROPOSALS_BUCKET  where proposals are written
    TOPIC_ARN         SNS topic for the summary
    ROLE_ARNS         comma-separated roles to manage
    DAYS              history window, default 30
"""

from __future__ import annotations

import gzip
import json
import os
from datetime import UTC, datetime, timedelta
from typing import Any

from .cloudtrail import calls_from_records
from .generate import generate
from .policy import Policy


def _client(name: str) -> Any:
    import boto3

    make: Any = boto3.client
    return make(name)


def read_trail(s3: Any, bucket: str, prefix: str, account: str, region: str, days: int, now: datetime) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for d in range(days):
        day = now - timedelta(days=d + 1)
        p = f"{prefix}AWSLogs/{account}/CloudTrail/{region}/{day:%Y/%m/%d}/"
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=p):
            for obj in page.get("Contents", []):
                body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
                records.extend(json.loads(gzip.decompress(body))["Records"])
    return records


def current_policy(iam: Any, role_arn: str) -> Policy | None:
    name = role_arn.rsplit("/", 1)[-1]
    names = iam.list_role_policies(RoleName=name)["PolicyNames"]
    if not names:
        return None
    doc = iam.get_role_policy(RoleName=name, PolicyName=names[0])["PolicyDocument"]
    return Policy.from_json(json.loads(doc) if isinstance(doc, str) else doc)


def diff(old: Policy | None, new: Policy) -> dict[str, list[str]]:
    def pairs(p: Policy | None) -> set[str]:
        if p is None:
            return set()
        return {f"{a} on {r}" for s in p.statements if s.effect == "Allow" for a in s.actions for r in s.resources}

    before, after = pairs(old), pairs(new)
    return {"added": sorted(after - before), "removed": sorted(before - after)}


def handler(event: dict[str, Any], context: Any, now: datetime | None = None) -> dict[str, Any]:
    env = os.environ
    now = now or datetime.now(UTC)
    s3, iam, sns = _client("s3"), _client("iam"), _client("sns")
    records = read_trail(s3, env["TRAIL_BUCKET"], env.get("TRAIL_PREFIX", ""), env["ACCOUNT_ID"], env["TRAIL_REGION"], int(env.get("DAYS", "30")), now)
    calls = calls_from_records(records)
    summary: dict[str, Any] = {"records": len(records), "roles": {}}
    for arn in [a for a in env["ROLE_ARNS"].split(",") if a]:
        mine = [c for c in calls if c.principal == arn]
        if not mine:
            summary["roles"][arn] = {"skipped": "no activity in the window; a policy from no evidence would deny everything"}
            continue
        proposal = generate(mine, "generalized")
        change = diff(current_policy(iam, arn), proposal)
        key = f"proposals/{now:%Y-%m-%d}/{arn.rsplit('/', 1)[-1]}.json"
        s3.put_object(
            Bucket=env["PROPOSALS_BUCKET"],
            Key=key,
            Body=json.dumps({"role": arn, "policy": proposal.to_json(), "diff": change, "calls": len(mine)}, indent=2).encode(),
            ContentType="application/json",
        )
        summary["roles"][arn] = {"key": key, "calls": len(mine), "added": len(change["added"]), "removed": len(change["removed"])}
    sns.publish(TopicArn=env["TOPIC_ARN"], Subject="Least-privilege proposals", Message=json.dumps(summary, indent=2))
    return summary
