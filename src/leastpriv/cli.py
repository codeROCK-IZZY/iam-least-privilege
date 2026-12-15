"""Command line.

leastpriv generate --records trail.json --role ARN [--strategy generalized]   policy JSON on stdout
leastpriv eval [--gate] [--out DIR]                                            the evaluation
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

from .cloudtrail import calls_from_records
from .evaluate import run
from .generate import STRATEGIES, generate


def _records(path: Path) -> list[dict]:  # type: ignore[type-arg]
    raw = path.read_bytes()
    doc = json.loads(gzip.decompress(raw) if path.suffix == ".gz" else raw)
    return list(doc["Records"] if isinstance(doc, dict) else doc)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="leastpriv")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="generate a policy from CloudTrail records")
    g.add_argument("--records", type=Path, nargs="+", required=True, help="CloudTrail log files (.json or .json.gz)")
    g.add_argument("--role", required=True, help="role ARN (the session issuer)")
    g.add_argument("--strategy", choices=STRATEGIES, default="generalized")
    e = sub.add_parser("eval", help="run the evaluation")
    e.add_argument("--gate", action="store_true")
    e.add_argument("--out", type=Path, default=Path("eval/reports"))
    a = p.parse_args(argv)

    if a.cmd == "generate":
        calls = [c for f in a.records for c in calls_from_records(_records(f)) if c.principal == a.role]
        if not calls:
            print(f"no activity for {a.role}; refusing to generate a policy from no evidence", file=sys.stderr)
            return 1
        print(generate(calls, a.strategy).dumps())
        return 0

    r = run(a.out)
    print((a.out / "summary.md").read_text(encoding="utf-8"))
    if a.gate:
        rows = {row["label"]: row for row in r["rows"]}
        chosen = rows["generalized, 30 days"]
        naive = rows["generalized, 30 days, event names taken literally"]
        problems = []
        if chosen["denied"]:
            problems.append(f"chosen policies deny {chosen['denied']} legitimate calls")
        if chosen["attacks_allowed"] > 1:
            problems.append(f"chosen policies allow {chosen['attacks_allowed']} attacks")
        if chosen["max_policy_chars"] > 6144:
            problems.append("a chosen policy exceeds IAM's size limit")
        if naive["denied"] == 0:
            problems.append("the naive-mapping ablation shows no breakage; the quirk handling is untested")
        if problems:
            print("GATE FAILED\n" + "\n".join(problems), file=sys.stderr)
            return 1
        print("gate: passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
