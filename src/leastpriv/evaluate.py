"""Evaluation: generate each role's policy from a window of history ending on day 60, then
replay days 60 to 90 against it.

- breakage: share of the next 30 days' legitimate calls the policy would deny (an outage);
- privilege: share of the account's permission space the policy grants, relative to the broad
  policy the role has today;
- attacks: of 14 things an attacker would try with the role's stolen credentials, how many
  the policy allows (70 attempts over the five roles).
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from . import simulate
from .cloudtrail import Call, calls_from_records
from .generate import STRATEGIES, Strategy, generate
from .policy import Policy

CUTOFF_DAY = 60
WINDOWS = (5, 14, 30, 60)


@dataclass
class Row:
    label: str
    strategy: str
    window: int | None
    future_calls: int
    denied: int
    denied_kinds: list[str]
    granted: int
    granted_current: int
    attacks_allowed: int
    attacks_total: int
    max_policy_chars: int

    @property
    def breakage(self) -> float:
        return self.denied / self.future_calls if self.future_calls else 0.0

    @property
    def privilege(self) -> float:
        return self.granted / self.granted_current if self.granted_current else 0.0


def split(calls: list[Call]) -> tuple[list[Call], list[Call]]:
    cutoff = simulate.START + timedelta(days=CUTOFF_DAY)
    return [c for c in calls if c.time < cutoff], [c for c in calls if c.time >= cutoff]


def window(calls: list[Call], days: int) -> list[Call]:
    start = simulate.START + timedelta(days=CUTOFF_DAY - days)
    return [c for c in calls if c.time >= start]


def measure(label: str, strategy: str, win: int | None, policies: dict[str, Policy], future: dict[str, list[Call]]) -> Row:
    uni = simulate.universe()
    denied, total, kinds = 0, 0, set()
    granted = granted_current = attacks = 0
    for role, policy in policies.items():
        for c in future[role]:
            total += 1
            if not policy.allows(c.action, c.resource):
                denied += 1
                kinds.add(f"{role}: {c.action}")
        granted += sum(policy.allows(a, r) for a, r in uni)
        granted_current += sum(simulate.CURRENT[role].allows(a, r) for a, r in uni)
        attacks += sum(policy.allows(a.action, a.resource) for a in simulate.ATTACKS)
    return Row(
        label,
        strategy,
        win,
        total,
        denied,
        sorted(kinds),
        granted,
        granted_current,
        attacks,
        len(simulate.ATTACKS) * len(policies),
        max(p.size_bytes() for p in policies.values()),
    )


def run(out: Path) -> dict[str, Any]:
    records = simulate.trail(days=90)
    calls = calls_from_records(records)
    by_role: dict[str, list[Call]] = defaultdict(list)
    for c in calls:
        by_role[c.principal.rsplit("/", 1)[-1]].append(c)
    past = {r: split(cs)[0] for r, cs in by_role.items()}
    future = {r: split(cs)[1] for r, cs in by_role.items()}

    rows = [measure("today's broad policies", "-", None, dict(simulate.CURRENT), future)]
    for strategy in STRATEGIES:
        for win in WINDOWS:
            policies = {r: generate(window(past[r], win), strategy) for r in simulate.ROLES}
            rows.append(measure(f"{strategy}, {win} days", strategy, win, policies, future))

    # Ablation: the same generator fed event names at face value (no S3 renames, no API version
    # stripping, no iam:PassRole inference).
    naive = calls_from_records(records, quirks=False)
    naive_by_role: dict[str, list[Call]] = defaultdict(list)
    for c in naive:
        naive_by_role[c.principal.rsplit("/", 1)[-1]].append(c)
    naive_policies = {r: generate(window(split(naive_by_role[r])[0], 30), "generalized") for r in simulate.ROLES}
    rows.append(measure("generalized, 30 days, event names taken literally", "generalized (naive mapping)", 30, naive_policies, future))

    chosen: Strategy = "generalized"
    final = {r: generate(window(past[r], 30), chosen) for r in simulate.ROLES}
    out.mkdir(parents=True, exist_ok=True)
    (out / "policies").mkdir(exist_ok=True)
    for r, p in final.items():
        (out / "policies" / f"{r}.json").write_text(p.dumps() + "\n", encoding="utf-8", newline="\n")
    result = {
        "events": len(records),
        "calls": len(calls),
        "cutoff_day": CUTOFF_DAY,
        "rows": [{**r.__dict__, "breakage": round(r.breakage, 4), "privilege": round(r.privilege, 4)} for r in rows],
        "chosen": f"{chosen}, 30 days",
        "attacks_allowed_by_chosen": {r: [a.name for a in simulate.ATTACKS if p.allows(a.action, a.resource)] for r, p in final.items()},
    }
    (out / "results.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    (out / "summary.md").write_text(summary(result), encoding="utf-8", newline="\n")
    return result


def summary(r: dict[str, Any]) -> str:
    lines = [
        "# Evaluation",
        "",
        f"{r['events']:,} CloudTrail events over 90 days, five roles. Policies generated from a window ending on day {r['cutoff_day']}, judged on the next 30 days.",
        "",
        "| Policy | Next 30 days' calls denied | Permission space granted (vs today) | Attacks allowed | Largest policy (chars, limit 6,144) |",
        "|---|---|---|---|---|",
    ]
    for row in r["rows"]:
        lines.append(
            f"| {row['label']} | {row['breakage']:.2%} ({row['denied']:,} of {row['future_calls']:,}) | {row['privilege']:.1%} | "
            f"{row['attacks_allowed']} / {row['attacks_total']} | {row['max_policy_chars']:,} |"
        )
    lines += ["", f"## Attacks the chosen policies ({r['chosen']}) still allow", ""]
    for role, names in r["attacks_allowed_by_chosen"].items():
        lines.append(f"- {role}: {', '.join(names) if names else 'none'}")
    lines += ["", "## What breaks", ""]
    for row in r["rows"]:
        if row["denied_kinds"]:
            lines.append(f"- {row['label']}: {'; '.join(row['denied_kinds'][:6])}{' ...' if len(row['denied_kinds']) > 6 else ''}")
    return "\n".join(lines) + "\n"
