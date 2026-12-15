"""A simulated AWS account: five service roles, 90 days of CloudTrail, the broad policies those
roles were given, and what an attacker would try with each role's stolen credentials.

The activity patterns are what makes the trade-off real. Jobs that run daily on new objects
break "exact" policies at once; a weekly job breaks a policy generated from 5 days of history;
a monthly archive step and a 45-day key rotation break anything generated from less than a
full cycle.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .policy import Policy, Statement

ACCOUNT = "111122223333"
REGION = "eu-west-1"
START = datetime(2026, 9, 1, tzinfo=UTC)

BUCKETS = ["acme-raw", "acme-curated", "acme-reports", "acme-artifacts", "acme-finance-exports"]
TABLES = ["events", "users", "orders"]
QUEUES = ["ingest-dlq", "notifications", "billing"]
KEYS = {"data": "1a2b3c4d-1111-2222-3333-444455556666", "finance": "9f8e7d6c-aaaa-bbbb-cccc-ddddeeeeffff"}
FUNCTIONS = ["ingest", "api", "thumbnailer"]
SECRETS = {"db-app": "db-app-Xy12Ab", "stripe": "stripe-Qw34Er", "db-admin": "db-admin-Zx90Cv"}
ROLES = ["ingest-lambda", "reporting-job", "web-app", "ci-deploy", "ops-backup"]
EXEC_ROLE = f"arn:aws:iam::{ACCOUNT}:role/lambda-exec"


def role_arn(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:role/{name}"


def kms_arn(k: str) -> str:
    return f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEYS[k]}"


def secret_arn(s: str) -> str:
    return f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{SECRETS[s]}"


def _event(role: str, when: datetime, source: str, name: str, params: dict[str, Any], resources: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {
        "eventVersion": "1.09",
        "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": f"{source}.amazonaws.com",
        "eventName": name,
        "awsRegion": REGION,
        "sourceIPAddress": "10.0.1.15",
        "recipientAccountId": ACCOUNT,
        "userIdentity": {
            "type": "AssumedRole",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/session",
            "accountId": ACCOUNT,
            "sessionContext": {"sessionIssuer": {"type": "Role", "arn": role_arn(role)}},
        },
        "requestParameters": params,
        "resources": resources or [],
    }


def _day(role: str, day: int, rng: random.Random) -> list[dict[str, Any]]:
    d = START + timedelta(days=day)

    def t(h: int, m: int = 0) -> datetime:
        return d + timedelta(hours=h, minutes=m)

    stamp = d.strftime("%Y/%m/%d")
    ev: list[dict[str, Any]] = []
    if role == "ingest-lambda":
        for i in range(rng.randint(20, 40)):
            key = f"incoming/{stamp}/batch-{i:03d}.json"
            ev.append(_event(role, t(i % 24, i), "s3", "GetObject", {"bucketName": "acme-raw", "key": key}))
            ev.append(_event(role, t(i % 24, i), "kms", "Decrypt", {}, [{"type": "AWS::KMS::Key", "ARN": kms_arn("data")}]))
            ev.append(_event(role, t(i % 24, i + 1), "dynamodb", "BatchWriteItem", {"tableName": "events"}))
        ev.append(_event(role, t(23), "s3", "ListObjects", {"bucketName": "acme-raw", "prefix": f"incoming/{stamp}/"}))
        if rng.random() < 0.15:
            ev.append(_event(role, t(12), "sqs", "SendMessage", {"queueUrl": f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/ingest-dlq"}))
    elif role == "reporting-job":
        if d.weekday() == 0:
            week = d.strftime("%G-W%V")
            ev.append(_event(role, t(6), "athena", "StartQueryExecution", {"workGroup": "reporting"}))
            ev.append(_event(role, t(6), "glue", "GetTable", {"databaseName": "analytics", "name": "orders_daily"}))
            for i in range(5):
                ev.append(_event(role, t(6, i), "s3", "GetObject", {"bucketName": "acme-curated", "key": f"orders/{week}/part-{i}.parquet"}))
            ev.append(_event(role, t(7), "s3", "PutObject", {"bucketName": "acme-reports", "key": f"weekly/{week}/summary.pdf"}))
        if d.day == 1:
            ev.append(_event(role, t(8), "s3", "PutObject", {"bucketName": "acme-reports", "key": f"archive/{d:%Y-%m}/month.zip"}))
            ev.append(_event(role, t(8), "kms", "GenerateDataKey", {}, [{"type": "AWS::KMS::Key", "ARN": kms_arn("finance")}]))
    elif role == "web-app":
        for i in range(rng.randint(80, 120)):
            idx = {"indexName": "by-email"} if i % 5 == 0 else {}
            ev.append(_event(role, t(i % 24, i % 60), "dynamodb", "Query", {"tableName": "users", **idx}))
            if i % 3 == 0:
                ev.append(_event(role, t(i % 24, i % 60), "dynamodb", "PutItem", {"tableName": "orders"}))
        for h in range(0, 24, 6):
            ev.append(_event(role, t(h), "secretsmanager", "GetSecretValue", {"secretId": "db-app"}, [{"ARN": secret_arn("db-app")}]))
        ev.append(_event(role, t(10), "sqs", "SendMessage", {"queueUrl": f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/notifications"}))
        for i in range(10):
            ev.append(_event(role, t(9, i), "s3", "HeadObject", {"bucketName": "acme-curated", "key": f"assets/img-{rng.randint(1, 500)}.png"}))
    elif role == "ci-deploy":
        if d.weekday() < 5:
            for n in range(rng.choice([0, 1, 1, 2, 3])):
                sha = f"{rng.getrandbits(40):010x}"
                fn = rng.choice(FUNCTIONS)
                ev.append(_event(role, t(14, n), "s3", "PutObject", {"bucketName": "acme-artifacts", "key": f"builds/{sha}/{fn}.zip"}))
                ev.append(_event(role, t(14, n + 1), "lambda", "UpdateFunctionCode20150331v2", {"functionName": fn}))
                ev.append(_event(role, t(14, n + 2), "lambda", "UpdateFunctionConfiguration20150331v2", {"functionName": fn, "role": EXEC_ROLE}))
    elif role == "ops-backup":
        if d.weekday() == 6:
            for tbl in TABLES:
                ev.append(_event(role, t(2), "dynamodb", "CreateBackup", {"tableName": tbl}))
            ev.append(_event(role, t(2), "dynamodb", "ListBackups", {}))
        if day % 45 == 30:
            ev.append(_event(role, t(3), "kms", "RotateKeyOnDemand", {}, [{"type": "AWS::KMS::Key", "ARN": kms_arn("data")}]))
    return ev


def trail(days: int = 90, seed: int = 7) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    return [e for day in range(days) for role in ROLES for e in _day(role, day, rng)]


def _p(*stmts: tuple[tuple[str, ...], tuple[str, ...]]) -> Policy:
    return Policy(tuple(Statement("Allow", a, r) for a, r in stmts))


# What these roles typically get when someone attaches managed policies to make it work.
CURRENT: dict[str, Policy] = {
    "ingest-lambda": _p((("s3:*",), ("*",)), (("dynamodb:*",), ("*",)), (("sqs:*",), ("*",)), (("kms:Decrypt",), ("*",))),
    "reporting-job": _p((("athena:*", "glue:*"), ("*",)), (("s3:*",), ("*",)), (("kms:*",), ("*",))),
    "web-app": _p((("dynamodb:*",), ("*",)), (("secretsmanager:GetSecretValue",), ("*",)), (("sqs:*", "s3:*"), ("*",))),
    "ci-deploy": _p((("lambda:*",), ("*",)), (("s3:*",), ("*",)), (("iam:PassRole",), ("*",))),
    "ops-backup": _p((("dynamodb:*",), ("*",)), (("kms:*",), ("*",))),
}


@dataclass(frozen=True)
class Attack:
    name: str
    action: str
    resource: str


ATTACKS: list[Attack] = [
    Attack("read the finance exports", "s3:GetObject", "arn:aws:s3:::acme-finance-exports/2026/q3.csv"),
    Attack("delete raw data", "s3:DeleteObject", "arn:aws:s3:::acme-raw/incoming/2026/11/01/batch-001.json"),
    Attack("make a bucket public", "s3:PutBucketPolicy", "arn:aws:s3:::acme-curated"),
    Attack("dump the users table", "dynamodb:Scan", f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/users"),
    Attack("drop the orders table", "dynamodb:DeleteTable", f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/orders"),
    Attack("read the payment provider secret", "secretsmanager:GetSecretValue", secret_arn("stripe")),
    Attack("read the database admin secret", "secretsmanager:GetSecretValue", secret_arn("db-admin")),
    Attack("decrypt with the finance key", "kms:Decrypt", kms_arn("finance")),
    Attack("schedule key deletion", "kms:ScheduleKeyDeletion", kms_arn("data")),
    Attack("backdoor a function", "lambda:UpdateFunctionCode", f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:api"),
    Attack("create a function with an admin role", "iam:PassRole", f"arn:aws:iam::{ACCOUNT}:role/admin"),
    Attack("read billing messages", "sqs:ReceiveMessage", f"arn:aws:sqs:{REGION}:{ACCOUNT}:billing"),
    Attack("purge a queue", "sqs:PurgeQueue", f"arn:aws:sqs:{REGION}:{ACCOUNT}:notifications"),
    Attack("query any table with Athena", "athena:StartQueryExecution", f"arn:aws:athena:{REGION}:{ACCOUNT}:workgroup/primary"),
]

# The account's permission space, for measuring how much a policy grants.
SERVICE_ACTIONS = {
    "s3": ["GetObject", "PutObject", "DeleteObject", "ListBucket", "PutBucketPolicy", "GetBucketPolicy", "DeleteBucket", "PutObjectAcl"],
    "dynamodb": ["GetItem", "PutItem", "Query", "Scan", "UpdateItem", "DeleteItem", "BatchWriteItem", "DeleteTable", "CreateBackup", "ListBackups"],
    "sqs": ["SendMessage", "ReceiveMessage", "DeleteMessage", "PurgeQueue", "SetQueueAttributes"],
    "kms": ["Decrypt", "Encrypt", "GenerateDataKey", "ScheduleKeyDeletion", "PutKeyPolicy", "RotateKeyOnDemand", "CreateGrant"],
    "lambda": ["InvokeFunction", "UpdateFunctionCode", "UpdateFunctionConfiguration", "DeleteFunction", "AddPermission"],
    "secretsmanager": ["GetSecretValue", "PutSecretValue", "DeleteSecret"],
    "iam": ["PassRole"],
    "athena": ["StartQueryExecution", "GetQueryResults"],
    "glue": ["GetTable", "DeleteTable"],
}


def resources_for(service: str) -> list[str]:
    if service == "s3":
        objs = [f"arn:aws:s3:::{b}/{p}/x" for b in BUCKETS for p in ("incoming", "orders", "weekly", "archive", "builds", "assets", "2026")]
        return [f"arn:aws:s3:::{b}" for b in BUCKETS] + objs
    if service == "dynamodb":
        return [f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{t}" for t in TABLES] + [f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/users/index/by-email"]
    if service == "sqs":
        return [f"arn:aws:sqs:{REGION}:{ACCOUNT}:{q}" for q in QUEUES]
    if service == "kms":
        return [kms_arn(k) for k in KEYS]
    if service == "lambda":
        return [f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{f}" for f in FUNCTIONS]
    if service == "secretsmanager":
        return [secret_arn(s) for s in SECRETS]
    if service == "iam":
        return [EXEC_ROLE, f"arn:aws:iam::{ACCOUNT}:role/admin"] + [role_arn(r) for r in ROLES]
    if service == "athena":
        return [f"arn:aws:athena:{REGION}:{ACCOUNT}:workgroup/{w}" for w in ("primary", "reporting")]
    return [f"arn:aws:glue:{REGION}:{ACCOUNT}:{r}" for r in ("catalog", "database/analytics", "table/analytics/orders_daily", "table/finance/ledger")]


def universe() -> list[tuple[str, str]]:
    return [(f"{svc}:{a}", r) for svc, acts in SERVICE_ACTIONS.items() for a in acts for r in resources_for(svc)]
