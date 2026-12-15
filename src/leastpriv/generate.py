"""Policies generated from observed calls.

Three strategies, from tightest to loosest:

- exact: every action on every resource ARN it was actually used on. It is as tight as
  possible, and it breaks the first time the job touches an object it hasn't touched before:
  tomorrow's file, next week's report.
- generalized: the same actions, with resources generalized where names are generated, not
  chosen. S3 object keys become their first path segment (`raw/2026/12/15/a.json` becomes
  `raw/*`), DynamoDB indexes become `index/*`, Secrets Manager ARNs lose their random
  suffix (`-??????`). Buckets, tables, queues, keys and functions stay exact.
- generalized + verbs: also widen each service's actions to the verb families seen
  (`s3:GetObject` becomes `s3:Get*`). This is common in hand-written policies, and the
  evaluation shows what it costs.

Statements are grouped so that actions with identical resource lists share one statement,
which keeps policies under IAM's size limit.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from typing import Literal

from .cloudtrail import Call
from .policy import Policy, Statement

Strategy = Literal["exact", "generalized", "generalized+verbs"]
STRATEGIES: tuple[Strategy, ...] = ("exact", "generalized", "generalized+verbs")

SECRET_SUFFIX = re.compile(r"(:secret:[^:]+)-[A-Za-z0-9]{6}$")
VERB = re.compile(r"^([a-z0-9-]+):(Get|List|Describe|Put|Delete|Create|Update|Batch|Send|Receive|Start|Invoke)")


def generalize_resource(arn: str) -> str:
    if arn.startswith("arn:aws:s3:::") and "/" in arn:
        bucket, key = arn[len("arn:aws:s3:::") :].split("/", 1)
        first = key.split("/", 1)[0] if "/" in key else ""
        return f"arn:aws:s3:::{bucket}/{first}/*" if first else f"arn:aws:s3:::{bucket}/*"
    if ":dynamodb:" in arn and "/index/" in arn:
        return arn.split("/index/")[0] + "/index/*"
    m = SECRET_SUFFIX.search(arn)
    if m:
        return arn[: m.start()] + m.group(1) + "-??????"
    return arn


def generalize_action(action: str) -> str:
    m = VERB.match(action)
    return f"{m.group(1)}:{m.group(2)}*" if m else action


def generate(calls: Iterable[Call], strategy: Strategy = "generalized") -> Policy:
    pairs: set[tuple[str, str]] = set()
    for c in calls:
        if c.denied:
            continue
        action, resource = c.action, c.resource
        if strategy != "exact":
            resource = generalize_resource(resource)
        if strategy == "generalized+verbs":
            action = generalize_action(action)
        pairs.add((action, resource))
    by_action: dict[str, set[str]] = defaultdict(set)
    for action, resource in pairs:
        by_action[action].add(resource)
    # A wildcard resource makes the specific ones redundant.
    by_resources: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for action, resources in by_action.items():
        key = ("*",) if "*" in resources else tuple(sorted(resources))
        by_resources[key].append(action)
    statements = [
        Statement("Allow", tuple(sorted(actions)), resources, sid=f"S{i}")
        for i, (resources, actions) in enumerate(sorted(by_resources.items(), key=lambda kv: sorted(kv[1])[0]))
    ]
    return Policy(tuple(statements))
