"""IAM identity policies and the part of AWS's evaluation logic that decides between them.

Supports Allow and Deny statements with Action/NotAction and Resource/NotResource, `*` and
`?` wildcards (actions are case-insensitive, resources case-sensitive), and the rule that an
explicit Deny beats any Allow, which beats the implicit deny. Conditions, permission
boundaries, SCPs and resource policies are out of scope. For an identity policy in a single
account, this is the decision AWS makes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any


@lru_cache(maxsize=4096)
def _pattern(glob: str, ignore_case: bool) -> re.Pattern[str]:
    rx = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in glob)
    return re.compile(f"^{rx}$", (re.I | re.S) if ignore_case else re.S)


def matches(glob: str, value: str, ignore_case: bool = False) -> bool:
    return bool(_pattern(glob, ignore_case).match(value))


@dataclass(frozen=True)
class Statement:
    effect: str = "Allow"
    actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ("*",)
    not_actions: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    sid: str = ""

    def applies(self, action: str, resource: str) -> bool:
        if self.actions and not any(matches(a, action, True) for a in self.actions):
            return False
        if self.not_actions and any(matches(a, action, True) for a in self.not_actions):
            return False
        if self.resources and not any(matches(r, resource) for r in self.resources):
            return False
        return not (self.not_resources and any(matches(r, resource) for r in self.not_resources))

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"Effect": self.effect}
        if self.sid:
            out = {"Sid": self.sid, **out}
        if self.actions:
            out["Action"] = list(self.actions) if len(self.actions) > 1 else self.actions[0]
        if self.not_actions:
            out["NotAction"] = list(self.not_actions)
        if self.resources:
            out["Resource"] = list(self.resources) if len(self.resources) > 1 else self.resources[0]
        if self.not_resources:
            out["NotResource"] = list(self.not_resources)
        return out


@dataclass(frozen=True)
class Policy:
    statements: tuple[Statement, ...] = field(default_factory=tuple)

    def allows(self, action: str, resource: str) -> bool:
        allowed = False
        for s in self.statements:
            if s.applies(action, resource):
                if s.effect == "Deny":
                    return False
                allowed = True
        return allowed

    def to_json(self) -> dict[str, Any]:
        return {"Version": "2012-10-17", "Statement": [s.to_json() for s in self.statements]}

    def dumps(self) -> str:
        return json.dumps(self.to_json(), indent=2)

    @staticmethod
    def from_json(doc: dict[str, Any]) -> Policy:
        def tup(v: Any) -> tuple[str, ...]:
            return () if v is None else (v,) if isinstance(v, str) else tuple(v)

        stmts = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
        return Policy(
            tuple(
                Statement(
                    effect=s["Effect"],
                    actions=tup(s.get("Action")),
                    resources=tup(s.get("Resource")) if "Resource" in s else (),
                    not_actions=tup(s.get("NotAction")),
                    not_resources=tup(s.get("NotResource")),
                    sid=s.get("Sid", ""),
                )
                for s in stmts
            )
        )

    def size_bytes(self) -> int:
        """Characters without whitespace, as IAM counts towards the 6,144-character managed
        policy limit."""
        return len(json.dumps(self.to_json(), separators=(",", ":")))
