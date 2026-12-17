#!/usr/bin/env python3
"""Code-quality metrics with a ratchet baseline (standard library only).

Measures the production code (app/netmon, scripts, bench, the Python host helpers):

- cyclomatic complexity and length of every function (McCabe-style count of decision points),
- module size in lines,
- duplicated code: the share of normalized source lines inside an 8-line window that occurs more than once,
- broad exception handlers that silently discard the error (``except Exception: pass``),
- the size of the browser assets the app serves (excluding vendored minified libraries and data files).

``--check`` compares against docs/quality-baseline.json and fails (exit 1) when new code adds debt:

- a function that is not in the baseline exceeds the complexity or length limit, or a baselined function grows
  more complex or longer than its recorded value;
- a module that is not in the baseline exceeds the module-size limit;
- duplicated code rises more than 0.5 percentage points above the baseline;
- more silent broad exception handlers than the baseline.

Oversized baselined modules that grow and browser assets that grow more than 10 % are reported as warnings.
Existing debt is recorded, not hidden: ``--write-baseline`` rewrites the file, and that diff is reviewed like code.

Usage:
  python3 scripts/quality_metrics.py                 # print the metrics as Markdown
  python3 scripts/quality_metrics.py --check         # gate against the baseline (CI)
  python3 scripts/quality_metrics.py --json out.json # machine-readable metrics
  python3 scripts/quality_metrics.py --write-baseline
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "docs" / "quality-baseline.json"
PY_DIRS = ("app/netmon", "scripts", "bench")
PY_FILES = ("host/netmon-apply-sites", "host/netmon-hostinfo")
STATIC = "app/netmon/static"
VENDORED = {"d3.min.js", "topojson-client.min.js"}

COMPLEXITY_LIMIT = 15
LENGTH_LIMIT = 120
MODULE_LIMIT = 1000
DUP_WINDOW = 8
DUP_TOLERANCE = 0.5          # percentage points
ASSET_TOLERANCE = 0.10       # fraction


def python_files(root: Path = ROOT) -> list[Path]:
    out = []
    for d in PY_DIRS:
        out += [p for p in sorted((root / d).rglob("*.py")) if "__pycache__" not in p.parts and not p.name.startswith("test_")]
    out += [root / f for f in PY_FILES if (root / f).exists()]
    return out


class _Complexity(ast.NodeVisitor):
    """Decision points of one function body; nested functions and classes are measured on their own."""

    def __init__(self):
        self.n = 1

    def generic_visit(self, node):
        if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler, ast.Assert)):
            self.n += 1
        elif isinstance(node, ast.BoolOp):
            self.n += len(node.values) - 1
        elif isinstance(node, ast.comprehension):
            self.n += 1 + len(node.ifs)
        elif isinstance(node, ast.match_case):
            self.n += 1
        super().generic_visit(node)

    def visit_FunctionDef(self, node):      # nested: counted separately
        pass

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef
    visit_Lambda = generic_visit


def complexity(fn: ast.AST) -> int:
    v = _Complexity()
    for stmt in fn.body:
        v.visit(stmt)
    return v.n


def functions(tree: ast.AST):
    """(qualified name, node) for every function, nested ones as outer.inner."""
    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}{child.name}"
                yield name, child
                yield from walk(child, name + ".")
            elif isinstance(child, ast.ClassDef):
                yield from walk(child, f"{prefix}{child.name}.")
            else:
                yield from walk(child, prefix)
    yield from walk(tree, "")


def silent_broad_excepts(tree: ast.AST) -> int:
    n = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
            if broad and all(isinstance(s, ast.Pass) for s in node.body):
                n += 1
    return n


def _normalized_lines(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def duplication(texts: dict[str, str], window: int = DUP_WINDOW) -> tuple[float, int, int, list[dict]]:
    """Percentage of normalized lines inside a repeated window, duplicated lines, total lines, and the largest clones."""
    seen: dict[str, list[tuple[str, int]]] = {}
    lines = {k: _normalized_lines(v) for k, v in texts.items()}
    for path, ls in lines.items():
        for i in range(len(ls) - window + 1):
            h = hashlib.sha256("\n".join(ls[i:i + window]).encode()).hexdigest()
            seen.setdefault(h, []).append((path, i))
    dup = {k: set() for k in lines}
    clones: dict[tuple, int] = {}
    for occ in seen.values():
        if len(occ) > 1:
            for path, i in occ:
                dup[path].update(range(i, i + window))
            key = tuple(sorted({p for p, _ in occ}))
            clones[key] = clones.get(key, 0) + 1
    total = sum(len(v) for v in lines.values())
    dupn = sum(len(v) for v in dup.values())
    top = [{"files": list(k), "windows": n} for k, n in sorted(clones.items(), key=lambda kv: -kv[1])[:10]]
    return (round(100.0 * dupn / total, 2) if total else 0.0), dupn, total, top


def _python_metrics(root: Path):
    funcs: dict[str, dict] = {}
    modules: dict[str, int] = {}
    texts: dict[str, str] = {}
    silent = 0
    for p in python_files(root):
        rel = p.relative_to(root).as_posix()
        text = p.read_text(encoding="utf-8")
        texts[rel] = text
        modules[rel] = len(text.splitlines())
        tree = ast.parse(text, filename=rel)
        silent += silent_broad_excepts(tree)
        for name, fn in functions(tree):
            key = f"{rel}::{name}"
            new = {"complexity": complexity(fn), "length": fn.end_lineno - fn.lineno + 1}
            old = funcs.get(key, new)      # a redefinition keeps the worse value
            funcs[key] = {k: max(new[k], old[k]) for k in new}
    return funcs, modules, texts, silent


def _assets(root: Path) -> dict[str, int]:
    return {p.name: p.stat().st_size for p in sorted((root / STATIC).glob("*"))
            if p.suffix in (".js", ".css") and p.name not in VENDORED}


def measure(root: Path = ROOT) -> dict:
    funcs, modules, texts, silent = _python_metrics(root)
    pct, dupn, total, top = duplication(texts)
    assets = _assets(root)
    cs = sorted(v["complexity"] for v in funcs.values())
    return {
        "limits": {"complexity": COMPLEXITY_LIMIT, "function_length": LENGTH_LIMIT, "module_lines": MODULE_LIMIT,
                   "duplication_window": DUP_WINDOW},
        "summary": {
            "python_files": len(modules), "python_lines": sum(modules.values()), "functions": len(funcs),
            "complexity_mean": round(sum(cs) / len(cs), 2) if cs else 0, "complexity_max": cs[-1] if cs else 0,
            "functions_over_complexity": sum(1 for v in funcs.values() if v["complexity"] > COMPLEXITY_LIMIT),
            "functions_over_length": sum(1 for v in funcs.values() if v["length"] > LENGTH_LIMIT),
            "modules_over_size": sum(1 for v in modules.values() if v > MODULE_LIMIT),
            "duplication_pct": pct, "duplicated_lines": dupn, "normalized_lines": total,
            "silent_broad_excepts": silent, "static_asset_bytes": sum(assets.values()),
        },
        "functions": funcs, "modules": modules, "static_assets": assets, "top_clones": top,
    }


def baseline_of(m: dict) -> dict:
    """The part of the metrics that is ratcheted: only the existing debt, so the file stays reviewable."""
    s = m["summary"]
    return {
        "_comment": "Generated by scripts/quality_metrics.py --write-baseline. Existing debt only; new debt fails CI. "
                    "Review every change to this file like code.",
        "functions": {k: v for k, v in sorted(m["functions"].items())
                      if v["complexity"] > COMPLEXITY_LIMIT or v["length"] > LENGTH_LIMIT},
        "modules": {k: v for k, v in sorted(m["modules"].items()) if v > MODULE_LIMIT},
        "duplication_pct": s["duplication_pct"], "silent_broad_excepts": s["silent_broad_excepts"],
        "static_asset_bytes": s["static_asset_bytes"],
    }


def check(m: dict, base: dict) -> tuple[list[str], list[str]]:
    fails, warns = [], []
    for k, v in sorted(m["functions"].items()):
        b = base["functions"].get(k)
        for metric, limit in (("complexity", COMPLEXITY_LIMIT), ("length", LENGTH_LIMIT)):
            if b is None and v[metric] > limit:
                fails.append(f"{k}: {metric} {v[metric]} exceeds the limit {limit} (new debt: split the function)")
            elif b is not None and v[metric] > max(b[metric], limit):
                fails.append(f"{k}: {metric} {v[metric]} is above its baseline {b[metric]} (do not grow recorded debt)")
    for k, n in sorted(m["modules"].items()):
        b = base["modules"].get(k)
        if b is None and n > MODULE_LIMIT:
            fails.append(f"{k}: {n} lines exceeds the module limit {MODULE_LIMIT} (new debt: split the module)")
        elif b is not None and n > b:
            warns.append(f"{k}: {n} lines, baseline {b} (oversized module grew)")
    s = m["summary"]
    if s["duplication_pct"] > base["duplication_pct"] + DUP_TOLERANCE:
        fails.append(f"duplicated code {s['duplication_pct']}% is above the baseline {base['duplication_pct']}% "
                     f"+ {DUP_TOLERANCE} points")
    if s["silent_broad_excepts"] > base["silent_broad_excepts"]:
        fails.append(f"{s['silent_broad_excepts']} silent broad exception handlers, baseline {base['silent_broad_excepts']} "
                     "(log or narrow the exception instead of 'except Exception: pass')")
    if s["static_asset_bytes"] > base["static_asset_bytes"] * (1 + ASSET_TOLERANCE):
        warns.append(f"browser assets {s['static_asset_bytes']} bytes, baseline {base['static_asset_bytes']} (+{ASSET_TOLERANCE:.0%} allowed)")
    return fails, warns


def markdown(m: dict, fails=None, warns=None, base=None) -> str:
    s = m["summary"]
    rows = [
        ("Python files / lines", f"{s['python_files']} / {s['python_lines']}", ""),
        ("Functions", s["functions"], ""),
        ("Cyclomatic complexity (mean / max)", f"{s['complexity_mean']} / {s['complexity_max']}", f"limit {COMPLEXITY_LIMIT}"),
        (f"Functions over complexity {COMPLEXITY_LIMIT}", s["functions_over_complexity"], ""),
        (f"Functions over {LENGTH_LIMIT} lines", s["functions_over_length"], ""),
        (f"Modules over {MODULE_LIMIT} lines", s["modules_over_size"], ""),
        ("Duplicated code", f"{s['duplication_pct']} %", f"{s['duplicated_lines']} of {s['normalized_lines']} lines, {DUP_WINDOW}-line windows"),
        ("Silent broad exception handlers", s["silent_broad_excepts"], ""),
        ("Browser assets (own JS/CSS)", f"{s['static_asset_bytes']:,} bytes", "vendored libraries excluded"),
    ]
    if base:
        rows = [(a, b, c) for a, b, c in rows]
        rows.append(("Baseline duplication / silent handlers / assets",
                     f"{base['duplication_pct']} % / {base['silent_broad_excepts']} / {base['static_asset_bytes']:,} bytes", ""))
    out = ["| Metric | Value | Note |", "|---|---|---|"] + [f"| {a} | {b} | {c} |" for a, b, c in rows]
    if fails is not None:
        out += ["", f"**Result: {'FAIL' if fails else ('WARNING' if warns else 'PASS')}**"]
        out += [f"- FAIL: {x}" for x in fails] + [f"- WARNING: {x}" for x in warns or []]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="fail on new debt compared with the baseline")
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--json", metavar="FILE", help="write the full metrics as JSON")
    ap.add_argument("--baseline", default=str(BASELINE))
    a = ap.parse_args(argv)
    m = measure()
    if a.write_baseline:
        Path(a.baseline).write_text(json.dumps(baseline_of(m), indent=1) + "\n", encoding="utf-8")
        print(f"wrote {a.baseline}")
        return 0
    fails = warns = base = None
    if a.check:
        base = json.loads(Path(a.baseline).read_text(encoding="utf-8"))
        fails, warns = check(m, base)
        m["result"] = {"state": "FAIL" if fails else ("WARNING" if warns else "PASS"), "failures": fails, "warnings": warns}
    if a.json:
        Path(a.json).write_text(json.dumps(m, indent=1) + "\n", encoding="utf-8")
    print(markdown(m, fails, warns, base), end="")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
