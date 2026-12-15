"""From CloudTrail records to the IAM permissions they used.

A CloudTrail event names an API call, not the IAM action that authorized it, and the
difference is where generated policies break. The quirks handled here are the documented ones
that bite in practice:

- S3: `ListObjects`/`ListObjectsV2`/`HeadBucket` need `s3:ListBucket` on the bucket;
  `HeadObject` needs `s3:GetObject`; multipart uploads need `s3:PutObject`; `CopyObject` needs
  `s3:GetObject` on the source and `s3:PutObject` on the destination.
- Lambda event names carry an API version (`UpdateFunctionCode20150331v2`), and `Invoke` is
  `lambda:InvokeFunction`.
- `iam:PassRole` is never logged as an event. It is implied when a call hands a role to a
  service, as `lambda:CreateFunction` does. A policy built only from event names misses it,
  and the first deployment fails.
- Secrets Manager ARNs end in a random six-character suffix. A policy must use
  `secret:name-??????` to survive the secret being recreated.
- Calls that failed with AccessDenied were never authorized. They count as evidence of
  attempts, not of need.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

SERVICE_PREFIX = {"monitoring": "cloudwatch", "email": "ses", "states": "states"}
API_VERSION = re.compile(r"\d{8}(v\d+)?$")

S3_BUCKET_ACTIONS = {"ListBucket", "GetBucketLocation", "GetBucketPolicy", "PutBucketPolicy", "GetBucketAcl", "PutBucketAcl", "DeleteBucket", "CreateBucket"}
S3_RENAME = {
    "ListObjects": "ListBucket",
    "ListObjectsV2": "ListBucket",
    "HeadBucket": "ListBucket",
    "HeadObject": "GetObject",
    "CreateMultipartUpload": "PutObject",
    "UploadPart": "PutObject",
    "CompleteMultipartUpload": "PutObject",
}
LAMBDA_RENAME = {"Invoke": "InvokeFunction", "InvokeAsync": "InvokeFunction"}


@dataclass(frozen=True)
class Call:
    """One authorized (or denied) action on one resource by one principal."""

    time: datetime
    principal: str
    action: str
    resource: str
    denied: bool = False
    context: dict[str, str] = field(default_factory=dict, compare=False, hash=False)


def _service(event: dict[str, Any]) -> str:
    svc = str(event["eventSource"]).split(".")[0]
    return SERVICE_PREFIX.get(svc, svc)


def _arn(service: str, region: str, account: str, rest: str) -> str:
    return f"arn:aws:{service}:{region}:{account}:{rest}"


def calls_from_event(event: dict[str, Any]) -> list[Call]:
    """The permissions one CloudTrail record exercised. Most records give one; a few give two."""
    svc = _service(event)
    name = API_VERSION.sub("", str(event["eventName"]))
    region = str(event.get("awsRegion", "us-east-1"))
    account = str(event.get("recipientAccountId") or event["userIdentity"].get("accountId", ""))
    principal = str(event["userIdentity"].get("sessionContext", {}).get("sessionIssuer", {}).get("arn") or event["userIdentity"]["arn"])
    when = datetime.fromisoformat(str(event["eventTime"]).replace("Z", "+00:00"))
    denied = event.get("errorCode") in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}
    p: dict[str, Any] = event.get("requestParameters") or {}
    out: list[tuple[str, str]] = []

    if svc == "s3":
        bucket = p.get("bucketName", "")
        if name == "CopyObject":
            src = str(p.get("x-amz-copy-source", "")).lstrip("/")
            out.append(("s3:GetObject", f"arn:aws:s3:::{src}"))
            out.append(("s3:PutObject", f"arn:aws:s3:::{bucket}/{p.get('key', '')}"))
        else:
            action = S3_RENAME.get(name, name)
            if action in S3_BUCKET_ACTIONS:
                out.append((f"s3:{action}", f"arn:aws:s3:::{bucket}"))
            else:
                out.append((f"s3:{action}", f"arn:aws:s3:::{bucket}/{p.get('key', '')}"))
    elif svc == "dynamodb":
        table = str(p.get("tableName", ""))
        rest = f"table/{table}" + (f"/index/{p['indexName']}" if p.get("indexName") else "")
        out.append((f"dynamodb:{name}", _arn("dynamodb", region, account, rest) if table else "*"))
    elif svc == "sqs":
        url = str(p.get("queueUrl", ""))
        qname = url.rstrip("/").split("/")[-1] if url else str(p.get("queueName", ""))
        out.append((f"sqs:{name}", _arn("sqs", region, account, qname)))
    elif svc == "kms":
        arns = [r["ARN"] for r in event.get("resources", []) if r.get("type") == "AWS::KMS::Key"]
        out.append((f"kms:{name}", arns[0] if arns else "*"))
    elif svc == "lambda":
        action = LAMBDA_RENAME.get(name, name)
        fn = str(p.get("functionName", ""))
        res = fn if fn.startswith("arn:") else _arn("lambda", region, account, f"function:{fn}")
        out.append((f"lambda:{action}", res))
        if action in {"CreateFunction", "UpdateFunctionConfiguration"} and p.get("role"):
            out.append(("iam:PassRole", str(p["role"])))
    elif svc == "secretsmanager":
        sid = str(p.get("secretId", ""))
        arns = [r["ARN"] for r in event.get("resources", []) if "secret" in str(r.get("ARN", ""))]
        res = arns[0] if arns else (sid if sid.startswith("arn:") else _arn("secretsmanager", region, account, f"secret:{sid}"))
        out.append((f"secretsmanager:{name}", res))
    elif svc == "athena":
        out.append((f"athena:{name}", _arn("athena", region, account, f"workgroup/{p.get('workGroup', 'primary')}")))
    elif svc == "glue":
        db, tbl = p.get("databaseName"), p.get("name") or p.get("tableName")
        out.append((f"glue:{name}", _arn("glue", region, account, "catalog")))
        if db:
            out.append((f"glue:{name}", _arn("glue", region, account, f"database/{db}")))
        if db and tbl:
            out.append((f"glue:{name}", _arn("glue", region, account, f"table/{db}/{tbl}")))
    elif svc == "iam":
        role = p.get("roleName") or p.get("userName")
        out.append((f"iam:{name}", f"arn:aws:iam::{account}:{'role' if p.get('roleName') else 'user'}/{role}" if role else "*"))
    elif svc == "sts":
        out.append((f"sts:{name}", str(p.get("roleArn", "*"))))
    else:
        out.append((f"{svc}:{name}", "*"))

    ctx = {"aws:SourceIp": str(event.get("sourceIPAddress", ""))}
    return [Call(when, principal, a, r, denied, ctx) for a, r in out]


def naive_calls_from_event(event: dict[str, Any]) -> list[Call]:
    """What a generator that takes event names at face value records: the action is
    `service:eventName` as logged, and nothing is inferred. Used to measure the quirks above."""
    correct = calls_from_event(event)
    raw = f"{_service(event)}:{event['eventName']}"
    first = correct[0]
    return [Call(first.time, first.principal, raw, first.resource, first.denied, first.context)]


def calls_from_records(records: list[dict[str, Any]], quirks: bool = True) -> list[Call]:
    convert = calls_from_event if quirks else naive_calls_from_event
    return [c for e in records for c in convert(e)]
