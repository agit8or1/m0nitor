#!/usr/bin/env python3
"""Type-check ratchet: compare mypy output with the recorded baseline (standard library only).

The baseline (docs/mypy-baseline.txt) lists the type errors that existed when type checking was introduced, without
line numbers so unrelated edits do not churn it. A type error that is not in the baseline fails; fixed errors are
reported so the baseline can shrink (--write-baseline). Never add an error to the baseline to make a change pass
unless it is reviewed like any other exception (docs/ENGINEERING_STANDARDS.md).

Usage: mypy ... > mypy.txt; python3 scripts/mypy_ratchet.py mypy.txt [--write-baseline]
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

BASELINE = Path(__file__).resolve().parent.parent / "docs" / "mypy-baseline.txt"
LINE = re.compile(r"^(?P<path>[^:\s]+\.py):\d+(?::\d+)?: error: (?P<msg>.*)$")


def errors(text: str) -> Counter:
    out = Counter()
    for line in text.splitlines():
        m = LINE.match(line.strip())
        if m:
            out[f"{m['path']}: {m['msg']}"] += 1
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="mypy ratchet against docs/mypy-baseline.txt")
    ap.add_argument("output", help="mypy output file")
    ap.add_argument("--baseline", default=str(BASELINE))
    ap.add_argument("--write-baseline", action="store_true")
    a = ap.parse_args(argv)
    text = Path(a.output).read_text(encoding="utf-8")
    cur = errors(text)
    if not cur and "Success:" not in text:
        print("NOT RUN: the mypy output has neither errors nor a success line (mypy did not complete)")
        return 1
    if a.write_baseline:
        Path(a.baseline).write_text("".join(f"{k}\n" * n for k, n in sorted(cur.items())), encoding="utf-8")
        print(f"wrote {a.baseline}: {sum(cur.values())} errors")
        return 0
    base = errors("\n".join(f"{ln.split(': ', 1)[0]}:0: error: {ln.split(': ', 1)[1]}"
                            for ln in Path(a.baseline).read_text(encoding="utf-8").splitlines() if ": " in ln))
    new, fixed = cur - base, base - cur
    print(f"mypy: {sum(cur.values())} errors, baseline {sum(base.values())}, new {sum(new.values())}, fixed {sum(fixed.values())}")
    for k in sorted(new):
        print(f"NEW: {k}")
    for k in sorted(fixed):
        print(f"fixed (remove from the baseline): {k}")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
