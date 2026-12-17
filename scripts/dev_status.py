#!/usr/bin/env python3
"""m0nitor development status: validate docs/roadmap.json and generate everything derived from it.

    python3 scripts/dev_status.py               regenerate the files below
    python3 scripts/dev_status.py --check       exit 1 if a generated file is out of date (CI)
    python3 scripts/dev_status.py --reconcile BEFORE AFTER
                                                every feature commit in BEFORE..AFTER must update
                                                docs/roadmap.json or name its roadmap item

docs/roadmap.json is the feature inventory and the one roadmap. Each feature records its implementation, testing,
production readiness and target release separately, and three independent indicators are calculated from it
(docs/roadmap-methodology.md):

    Development completion   implementation credit: complete 100, substantial 75, partial 50, early 25, not started 0
    Testing & validation     verified 100, partly verified 75, automated tests only 50, not tested 0
    Production readiness     share of features implemented, verified on real data and marked ready

Only current-release features count; future-release items and verification tasks are listed but never counted.
Every percentage is rounded down.

Generated:
    docs/ROADMAP.md               the public roadmap
    ROADMAP.md                    root pointer with the headline numbers
    docs/vendor-compatibility.md  vendor implementation / parser test / lab / real-device matrix
    docs/dev-status.json          machine-readable status
    docs/dev-status.svg           status card, light
    docs/dev-status-dark.svg      status card, dark
    docs/badges/*.svg             one badge per indicator
    README.md                     the block between the dev-status markers

Standard library only. Output is deterministic (no timestamps beyond the roadmap's asOf), so regenerating an
unchanged roadmap changes nothing and CI never commits in a loop. Nothing here changes a testing or readiness claim:
those come only from docs/roadmap.json, and the validator refuses claims without evidence.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape  # nosec B406 # nosemgrep: use-defused-xml -- escape() writes XML, nothing is parsed

ROOT = Path(__file__).resolve().parent.parent
ROADMAP_JSON = "docs/roadmap.json"
SCHEMA = 2

IMPLEMENTATION = {  # value: (label, development credit %)
    "complete": ("Implemented", 100),
    "substantial": ("Substantially implemented", 75),
    "partial": ("Partially implemented", 50),
    "early": ("Early implementation", 25),
    "not_started": ("Not started", 0),
}
TESTING = {  # value: (label, testing & validation credit %)
    "verified": ("Verified", 100),
    "verified_partial": ("Partly verified", 75),
    "automated": ("Automated tests", 50),
    "none": ("Not tested", 0),
}
READINESS = {"ready": "Ready", "not_ready": "Not yet"}
RELEASES = {"current": "Current release", "future": "Future release"}
KINDS = ("feature", "tooling", "verification")
PROGRESS = {"done": "Done", "in_progress": "In progress", "not_started": "Not started"}
EVIDENCE = {
    "production": "in use on the reference deployment (OPNsense)",
    "staging": "checked on a staging copy against the reference deployment's real data",
    "lab": "measured in an isolated lab or benchmark stack",
    "ci": "CI only (accepted as verification for test, CI and documentation tooling)",
}
REAL_EVIDENCE = {"production", "staging", "lab"}
INDICATORS = {  # key: (label, light colour, dark colour)
    "development": ("Development completion", "#2563EB", "#60A5FA"),
    "testing": ("Testing & validation", "#7C3AED", "#A78BFA"),
    "readiness": ("Production readiness", "#15803D", "#4ADE80"),
}
THEMES = {
    "light": {"bg": "#FFFFFF", "stroke": "#D8E0EA", "t": "#172033", "m": "#5B6B82", "k": "#EEF2F7"},
    "dark": {"bg": "#0D1117", "stroke": "#30363D", "t": "#E6EDF3", "m": "#8B949E", "k": "#21262D"},
}
GENERATED = ("docs/ROADMAP.md", "ROADMAP.md", "docs/vendor-compatibility.md", "docs/dev-status.json",
             "docs/dev-status.svg", "docs/dev-status-dark.svg",
             *(f"docs/badges/{k}.svg" for k in INDICATORS))
README_START, README_END = "<!-- dev-status:start -->", "<!-- dev-status:end -->"
FEATURE_SUBJECT = re.compile(r"^(v\d+\.\d+\b|feat(\(|:|!))", re.I)
TRAILER = re.compile(r"^Roadmap:[ \t]*(.+)$", re.M | re.I)
VENDOR_STATUS = {"verified": "Verified on hardware", "awaiting": "Implemented, awaiting verification",
                 "generic": "Generic profile, awaiting verification"}


class RoadmapError(ValueError):
    pass


# --------------------------------------------------------------------------------------------- loading


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def app_version() -> str:
    m = re.search(r'__version__\s*=\s*"([^"]+)"', read("app/netmon/__init__.py"))
    if not m:
        raise RoadmapError("app/netmon/__init__.py has no __version__")
    return m.group(1)


def vendor_profiles() -> dict[str, dict]:
    """PROFILES from app/netmon/vendors.py, read with ast (the app's dependencies are not needed)."""
    tree = ast.parse(read("app/netmon/vendors.py"))
    consts = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                consts[node.targets[0].id] = node.value.value
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "PROFILES":
            out = {}
            for k, v in zip(node.value.keys, node.value.values):
                args, kw = v.args, {x.arg: x.value for x in v.keywords}
                status = args[1]
                status = consts.get(status.id, status.id) if isinstance(status, ast.Name) else status.value

                def lit(name, default=None):
                    return ast.literal_eval(kw[name]) if name in kw else default
                out[k.value] = {"name": args[0].value, "status": status, "parser": lit("parser"),
                                "decisions": lit("decisions", False), "response": lit("response")}
            return out
    raise RoadmapError("PROFILES not found in app/netmon/vendors.py")


def parser_tested(parser: str | None) -> bool:
    """A parser counts as tested when a test module exercises it by name with synthetic input."""
    if not parser:
        return False
    for f in sorted((ROOT / "app/tests").glob("test_*.py")):
        if re.search(r"[\"']%s[\"']" % re.escape(parser), f.read_text(encoding="utf-8")):
            return True
    return False


def load(path: str = ROADMAP_JSON) -> dict:
    data = json.loads(read(path))
    validate(data)
    return data


def kind(it: dict) -> str:
    return it.get("kind", "feature")


def is_task(it: dict) -> bool:
    return kind(it) == "verification"


def validate(data: dict, profiles: dict | None = None) -> None:
    errs = []
    if data.get("schema") != SCHEMA:
        errs.append(f"schema must be {SCHEMA}")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(data.get("asOf", ""))):
        errs.append("asOf must be YYYY-MM-DD")
    cats = data.get("categories") or []
    cat_ids = [c.get("id") for c in cats]
    if len(set(cat_ids)) != len(cat_ids):
        errs.append("duplicate category id")
    for c in cats:
        for f in ("id", "title", "short"):
            if not c.get(f):
                errs.append(f"category {c.get('id')}: missing {f}")
        if c.get("docs") and c["docs"] not in GENERATED and not (ROOT / c["docs"]).exists():
            errs.append(f"category {c['id']}: docs {c['docs']} does not exist")
    seen, titles = set(), set()
    for it in data.get("items") or []:
        iid = it.get("id", "?")
        w = f"item {iid}"
        if iid in seen:
            errs.append(f"{w}: duplicate id")
        seen.add(iid)
        t = re.sub(r"\W+", " ", str(it.get("title", "")).lower()).strip()
        if t in titles:
            errs.append(f"{w}: duplicate title (one feature, one item)")
        titles.add(t)
        if not re.fullmatch(r"[a-z0-9]+(\.[a-z0-9-]+)+", iid):
            errs.append(f"{w}: id must look like area.name")
        if it.get("category") not in cat_ids:
            errs.append(f"{w}: unknown category {it.get('category')!r}")
        if not it.get("title"):
            errs.append(f"{w}: missing title")
        if kind(it) not in KINDS:
            errs.append(f"{w}: unknown kind {kind(it)!r}")
        if it.get("release") not in RELEASES:
            errs.append(f"{w}: release must be current or future")
        if "since" in it and not re.fullmatch(r"v\d+\.\d+", str(it["since"])):
            errs.append(f"{w}: since must look like v1.23")
        ev = it.get("evidence")
        if ev is not None and ev not in EVIDENCE:
            errs.append(f"{w}: unknown evidence {ev!r}")
        if it.get("blocked_by") is not None and not str(it["blocked_by"]).strip():
            errs.append(f"{w}: blocked_by must say what blocks it")
        if is_task(it):
            for f in ("implementation", "testing", "readiness", "tests"):
                if f in it:
                    errs.append(f"{w}: a verification task has progress, not {f}")
            if it.get("progress") not in PROGRESS:
                errs.append(f"{w}: progress must be one of {', '.join(PROGRESS)}")
            if it.get("progress") == "done" and ev not in REAL_EVIDENCE:
                errs.append(f"{w}: a done verification task needs production, staging or lab evidence")
            continue
        impl, test, ready = it.get("implementation"), it.get("testing"), it.get("readiness")
        if impl not in IMPLEMENTATION:
            errs.append(f"{w}: unknown implementation {impl!r}")
        if test not in TESTING:
            errs.append(f"{w}: unknown testing {test!r}")
        if ready not in READINESS:
            errs.append(f"{w}: readiness must be ready or not_ready")
        if "progress" in it:
            errs.append(f"{w}: progress is for verification tasks only")
        # testing claims need evidence; the generator never invents them
        if test in ("verified", "verified_partial"):
            if ev in REAL_EVIDENCE or (kind(it) == "tooling" and ev == "ci" and test == "verified"):
                pass
            else:
                errs.append(f"{w}: {test} needs production, staging or lab evidence (ci only for kind=tooling)")
        elif ev is not None:
            errs.append(f"{w}: evidence {ev!r} recorded but testing is {test!r}; use verified or verified_partial")
        tests = it.get("tests")
        if test == "automated" and not tests:
            errs.append(f"{w}: automated testing must list the test files in tests")
        for f in tests or []:
            if not re.fullmatch(r"(app/tests|scripts)/test_[\w]+\.py", f) or not (ROOT / f).exists():
                errs.append(f"{w}: test file {f} does not exist")
        if impl == "not_started" and test != "none":
            errs.append(f"{w}: nothing to test when implementation is not_started")
        if ready == "ready" and (impl != "complete" or test != "verified" or it.get("blocked_by")):
            errs.append(f"{w}: ready needs implementation complete, testing verified and nothing blocking")
        if impl in ("substantial", "partial", "early") and not it.get("note"):
            errs.append(f"{w}: {impl} needs a note saying what is missing")
    if not data.get("items"):
        errs.append("no items")
    for c in cats:
        if not any(i.get("category") == c.get("id") for i in data.get("items") or []):
            errs.append(f"category {c.get('id')}: no items")
    # vendor matrix: must list exactly the profiles in vendors.py, and real-device claims must match the code
    profiles = vendor_profiles() if profiles is None else profiles
    vids = [v.get("id") for v in data.get("vendors") or []]
    if sorted(vids) != sorted(profiles):
        errs.append(f"vendors must list exactly the vendors.py profiles: missing {sorted(set(profiles) - set(vids))}, "
                    f"unknown {sorted(set(vids) - set(profiles))}")
    for v in data.get("vendors") or []:
        p = profiles.get(v.get("id"))
        for f in ("lab", "real_device"):
            if v.get(f) not in ("yes", "no"):
                errs.append(f"vendor {v.get('id')}: {f} must be yes or no")
        if p and (v.get("real_device") == "yes") != (p["status"].lower() == "verified"):
            errs.append(f"vendor {v['id']}: real_device={v.get('real_device')} but vendors.py says {p['status']}; "
                        "change both together")
    if errs:
        raise RoadmapError("docs/roadmap.json is invalid:\n  - " + "\n  - ".join(errs))


# --------------------------------------------------------------------------------------------- calculation


def counted(items) -> list[dict]:
    """The items the three indicators are calculated over: current-release features (tooling included)."""
    return [i for i in items if not is_task(i) and i["release"] == "current"]


def indicators(items) -> dict:
    cur = counted(items)
    n = len(cur)
    dev = sum(IMPLEMENTATION[i["implementation"]][1] for i in cur)
    tst = sum(TESTING[i["testing"]][1] for i in cur)
    rdy = sum(1 for i in cur if i["readiness"] == "ready")
    return {
        "features": n,
        "development": {"percent": dev // n if n else 0, "implemented": sum(i["implementation"] == "complete" for i in cur),
                        "counts": {k: sum(i["implementation"] == k for i in cur) for k in IMPLEMENTATION}},
        "testing": {"percent": tst // n if n else 0, "verified": sum(i["testing"] == "verified" for i in cur),
                    "counts": {k: sum(i["testing"] == k for i in cur) for k in TESTING}},
        "readiness": {"percent": 100 * rdy // n if n else 0, "ready": rdy},
    }


def vendor_rows(data: dict, profiles: dict) -> list[dict]:
    rows = []
    for v in data["vendors"]:
        p = profiles[v["id"]]
        impl = "generic" if p["status"].lower() == "generic" or not p["parser"] else "parser"
        tested = parser_tested(p["parser"])
        if v["real_device"] == "yes" and tested:
            status = "verified"
        else:
            status = "awaiting" if impl == "parser" else "generic"  # a parser passing synthetic tests is never verified
        rows.append({"id": v["id"], "name": p["name"], "profile": p["status"].upper(), "implementation": impl,
                     "parser": p["parser"], "parser_tests": "pass" if tested else ("n/a" if impl == "generic" else "none"),
                     "lab": v["lab"], "real_device": v["real_device"], "decisions": bool(p["decisions"]),
                     "enforcement": p["response"] or "", "status": status, "note": v.get("note", "")})
    return rows


def compute(data: dict, version: str, profiles: dict) -> dict:
    items = data["items"]
    overall = indicators(items)
    cats = []
    for c in data["categories"]:
        its = [i for i in items if i["category"] == c["id"]]
        ind = indicators(its)
        cats.append({"id": c["id"], "title": c["title"], "short": c["short"], **ind,
                     "future": sum(1 for i in its if not is_task(i) and i["release"] == "future"),
                     "tasks": sum(1 for i in its if is_task(i))})
    vrows = vendor_rows(data, profiles)
    future = [i for i in items if not is_task(i) and i["release"] == "future"]
    tasks = [i for i in items if is_task(i)]
    cur = counted(items)

    def brief(i):
        return {k: i[k] for k in ("id", "title", "implementation", "testing", "readiness", "release", "progress",
                                  "blocked_by") if k in i}

    return {
        "schema": SCHEMA, "project": "m0nitor", "version": version, "asOf": data["asOf"], "source": ROADMAP_JSON,
        "methodology": "docs/roadmap-methodology.md",
        "method": {
            "scope": "Current-release features only. Future-release items and verification tasks are listed, never counted.",
            "development": {k: v[1] for k, v in IMPLEMENTATION.items()},
            "testing": {k: v[1] for k, v in TESTING.items()},
            "readiness": "ready = implemented, verified on production, staging or lab evidence, nothing blocking",
            "rounding": "down",
        },
        "indicators": {k: overall[k]["percent"] for k in INDICATORS},
        "features": {"current": len(cur), "future": len(future), "verification_tasks": len(tasks)},
        "development": overall["development"], "testing": overall["testing"], "readiness": overall["readiness"],
        "incomplete": [brief(i) for i in cur if i["implementation"] != "complete"],
        "awaiting_verification": [i["id"] for i in cur if i["implementation"] == "complete" and i["testing"] != "verified"],
        "future": [brief(i) for i in future],
        "verification_tasks": [brief(i) for i in tasks],
        "categories": [{"id": c["id"], "title": c["title"], "features": c["features"], "future": c["future"],
                        "verification_tasks": c["tasks"],
                        **{k: c[k]["percent"] for k in INDICATORS}} for c in cats],
        "vendors": {"total": len(vrows), "verified_on_hardware": sum(r["status"] == "verified" for r in vrows),
                    "vendor_parser_unverified": sum(r["status"] == "awaiting" for r in vrows),
                    "generic_unverified": sum(r["status"] == "generic" for r in vrows),
                    "rows": [{k: r[k] for k in ("id", "name", "profile", "implementation", "parser_tests", "lab",
                                                "real_device", "status")} for r in vrows]},
        "_cats": cats, "_overall": overall, "_vrows": vrows, "_future": future, "_tasks": tasks,
    }


# --------------------------------------------------------------------------------------------- rendering


def _w(text: str, size: float) -> float:
    """Rough text width for layout (average glyph ~0.56 em)."""
    return len(text) * size * 0.56


def svg(stats: dict, theme: str) -> str:
    th = THEMES[theme]
    col = {k: v[1 if theme == "light" else 2] for k, v in INDICATORS.items()}
    W, X0 = 880, 24
    o = stats["_overall"]
    cats = stats["_cats"]
    rows = (len(cats) + 1) // 2
    top = 214
    H = top + rows * 24 + 30
    desc = (f"m0nitor v{stats['version']}, {o['features']} current-release features: development completion "
            f"{o['development']['percent']}%, testing and validation {o['testing']['percent']}%, production readiness "
            f"{o['readiness']['percent']}%.")
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
           f'aria-labelledby="title desc">',
           '<title id="title">m0nitor development status</title>', f'<desc id="desc">{escape(desc)}</desc>',
           '<style>text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}'
           f'.t{{fill:{th["t"]}}}.m{{fill:{th["m"]}}}.k{{fill:{th["k"]}}}</style>',
           f'<rect x="0.5" y="0.5" width="{W - 1}" height="{H - 1}" rx="8" fill="{th["bg"]}" stroke="{th["stroke"]}"/>',
           f'<text class="t" x="{X0}" y="38" font-size="18" font-weight="600">m0nitor development status</text>',
           f'<text class="m" x="{W - 24}" y="38" font-size="13" text-anchor="end">v{escape(stats["version"])} · '
           f'{o["features"]} current-release features · as of {escape(stats["asOf"])}</text>']
    sub = {
        "development": f"{o['development']['implemented']} of {o['features']} fully implemented",
        "testing": f"{o['testing']['verified']} verified · {o['testing']['counts']['automated']} automated only",
        "readiness": f"{o['readiness']['ready']} of {o['features']} ready for production",
    }
    bw = 256
    for n, k in enumerate(INDICATORS):
        x = X0 + n * (bw + 32)
        pct = o[k]["percent"]
        out += [f'<text class="m" x="{x}" y="70" font-size="13">{escape(INDICATORS[k][0])}</text>',
                f'<text class="t" x="{x}" y="104" font-size="30" font-weight="700">{pct}%</text>',
                f'<rect class="k" x="{x}" y="116" width="{bw}" height="12" rx="6"/>',
                f'<rect x="{x}" y="116" width="{bw * pct / 100:.1f}" height="12" rx="6" fill="{col[k]}">'
                f'<title>{escape(INDICATORS[k][0])}: {pct}%</title></rect>',
                f'<text class="m" x="{x}" y="146" font-size="12">{escape(sub[k])}</text>']
    out.append(f'<text class="t" x="{X0}" y="190" font-size="14" font-weight="600">By category</text>')
    lx = W - 24
    for k in reversed(list(INDICATORS)):
        lab = {"development": "Development", "testing": "Testing", "readiness": "Readiness"}[k]
        out.append(f'<text class="m" x="{lx}" y="190" font-size="12" text-anchor="end">{lab}</text>')
        lx -= _w(lab, 12) + 4
        out.append(f'<rect x="{lx - 10:.0f}" y="181" width="10" height="10" rx="2" fill="{col[k]}"/>')
        lx -= 26
    colw = 404
    for i, c in enumerate(cats):
        cx = X0 + (i // rows) * (colw + 24)
        cy = top + (i % rows) * 24
        out.append(f'<text class="t" x="{cx}" y="{cy + 9}" font-size="12">{escape(c["short"])}</text>')
        for j, k in enumerate(INDICATORS):  # three thin stacked bars: development, testing, readiness
            y = cy - 1 + j * 4
            pct = c[k]["percent"] if c["features"] else 0
            out.append(f'<rect class="k" x="{cx + 170}" y="{y}" width="112" height="3"/>')
            if pct:
                out.append(f'<rect x="{cx + 170}" y="{y}" width="{112 * pct / 100:.1f}" height="3" fill="{col[k]}">'
                           f'<title>{escape(c["title"])} — {escape(INDICATORS[k][0])}: {pct}%</title></rect>')
        txt = (" / ".join(str(c[k]["percent"]) for k in INDICATORS) + "%") if c["features"] else "future only"
        out.append(f'<text class="m" x="{cx + colw}" y="{cy + 9}" font-size="12" text-anchor="end">{txt}</text>')
    out.append(f'<text class="m" x="{X0}" y="{H - 12}" font-size="11">Three separate measures; future-release items '
               'are not counted. Generated from docs/roadmap.json by scripts/dev_status.py.</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def badge(key: str, pct: int) -> str:
    label, value = INDICATORS[key][0].lower(), f"{pct}%"
    lw, vw = int(_w(label, 11) + 14), int(_w(value, 11) + 14)
    W = lw + vw
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="20" viewBox="0 0 {W} 20" role="img" '
            f'aria-label="{escape(label)}: {value}"><title>{escape(label)}: {value}</title>'
            f'<rect width="{lw}" height="20" rx="3" fill="#555"/><rect x="{lw}" width="{vw}" height="20" rx="3" '
            f'fill="{INDICATORS[key][1]}"/><rect x="{lw}" width="4" height="20" fill="{INDICATORS[key][1]}"/>'
            '<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">'
            f'<text x="{lw / 2:.1f}" y="14">{escape(label)}</text><text x="{lw + vw / 2:.1f}" y="14">{value}</text>'
            "</g></svg>\n")


def text_bar(pct: int, width: int = 20) -> str:
    full = pct * width // 100
    return "█" * full + "░" * (width - full)


def anchor(title: str) -> str:
    return re.sub(r"[^\w\- ]", "", title.lower()).strip().replace(" ", "-")


def headline(o: dict) -> str:
    return (f"**Development completion {o['development']['percent']}%** · "
            f"**Testing & validation {o['testing']['percent']}%** · "
            f"**Production readiness {o['readiness']['percent']}%**")


def cell(text: str) -> str:
    return str(text).replace("|", "/")


def item_row(i: dict) -> str:
    impl = IMPLEMENTATION[i["implementation"]][0]
    test = TESTING[i["testing"]][0] + (f" ({i['evidence']})" if i.get("evidence") else "")
    note = i.get("note", "")
    if i.get("blocked_by"):
        note = f"Blocked by: {i['blocked_by']} {note}".strip()
    if i.get("tests"):
        note = (note + " Tests: " + ", ".join(f"`{Path(t).name}`" for t in i["tests"]) + ".").strip()
    return (f"| {cell(i['title'])} <sub>`{i['id']}`</sub> | {impl} | {test} | {READINESS[i['readiness']]} | "
            f"{i.get('since', '')} | {cell(note)} |")


def roadmap_md(data: dict, stats: dict) -> str:
    o = stats["_overall"]
    items = data["items"]
    cur = counted(items)
    L = ["# m0nitor roadmap", "",
         "<!-- Generated from docs/roadmap.json by scripts/dev_status.py. Do not edit by hand. -->", "",
         "Not commitments; items are ordered roughly by value within each category. m0nitor is **pre-release**: it "
         "runs in production on the maintainer's network, there is no installer yet and interfaces may change "
         "between versions.", "",
         "<picture>", '  <source media="(prefers-color-scheme: dark)" srcset="dev-status-dark.svg">',
         f'  <img src="dev-status.svg" alt="Development completion {o["development"]["percent"]}%, testing and '
         f'validation {o["testing"]["percent"]}%, production readiness {o["readiness"]["percent"]}%" width="880">',
         "</picture>", "",
         f"{headline(o)} — {o['features']} current-release features (v{stats['version']}, roadmap as of "
         f"{stats['asOf']}). {len(stats['_future'])} future-release items and {len(stats['_tasks'])} verification "
         "tasks are listed but not counted.", "",
         "Related: [how progress is measured](roadmap-methodology.md) · "
         "[vendor compatibility matrix](vendor-compatibility.md) · [field validation](field-validation.md) · "
         "[changelog](../CHANGELOG.md) · machine-readable: [roadmap.json](roadmap.json), "
         "[dev-status.json](dev-status.json)", "",
         "## How progress is measured", "",
         "Three separate measures over the current-release features; they are never combined into one number. "
         "Details: [roadmap-methodology.md](roadmap-methodology.md).", "",
         "| Measure | Per feature | Shown here |", "|---|---|---|",
         "| **Development completion** | " + ", ".join(f"{v[0].lower()} {v[1]}%" for v in IMPLEMENTATION.values())
         + f" | {o['development']['percent']}% ({o['development']['implemented']} of {o['features']} fully implemented) |",
         "| **Testing & validation** | " + ", ".join(f"{v[0].lower()} {v[1]}%" for v in TESTING.values())
         + f" | {o['testing']['percent']}% ({o['testing']['verified']} verified on real data) |",
         f"| **Production readiness** | ready = implemented, verified on real data, nothing blocking | "
         f"{o['readiness']['percent']}% ({o['readiness']['ready']} of {o['features']} ready) |", "",
         "A feature is not incomplete because it is untested: that shows in the second and third measures. Evidence: "
         + "; ".join(f"`{k}` = {v}" for k, v in EVIDENCE.items()) + ". *Automated tests* means the listed test files "
         "exercise the feature with synthetic data.", "",
         "## Progress by category", "",
         "| Category | Development | Testing & validation | Production ready | Features | Future |",
         "|---|---|---|---|---|---|"]
    for c in stats["_cats"]:
        if c["features"]:
            L.append(f"| [{c['title']}](#{anchor(c['title'])}) | `{text_bar(c['development']['percent'], 10)}` "
                     f"{c['development']['percent']}% | {c['testing']['percent']}% | {c['readiness']['percent']}% | "
                     f"{c['features']} | {c['future']} |")
        else:
            L.append(f"| [{c['title']}](#{anchor(c['title'])}) | future only | — | — | 0 | {c['future']} |")
    L.append(f"| **Overall** | `{text_bar(o['development']['percent'], 10)}` **{o['development']['percent']}%** | "
             f"**{o['testing']['percent']}%** | **{o['readiness']['percent']}%** | **{o['features']}** | "
             f"{len(stats['_future'])} |")
    inc = [i for i in cur if i["implementation"] != "complete"]
    L += ["", "## Not yet fully implemented (current release)", "",
          "| Feature | Implementation | Testing | Notes |", "|---|---|---|---|"]
    L += [f"| {cell(i['title'])} <sub>`{i['id']}`</sub> | {IMPLEMENTATION[i['implementation']][0]} "
          f"({IMPLEMENTATION[i['implementation']][1]}%) | {TESTING[i['testing']][0]} | {cell(i.get('note', ''))} |"
          for i in inc]
    aw = [i for i in cur if i["implementation"] == "complete" and i["testing"] != "verified"]
    L += ["", "## Implemented, awaiting verification", "",
          f"{len(aw)} features are implemented and count fully towards development completion, but are not yet verified "
          "on real traffic or hardware: " + ", ".join(f"{i['title']} (`{i['id']}`, {TESTING[i['testing']][0].lower()})"
                                                       for i in aw) + "."]
    for c in data["categories"]:
        its = [i for i in cur if i["category"] == c["id"]]
        st = next(x for x in stats["_cats"] if x["id"] == c["id"])
        L += ["", f"## {c['title']}", ""]
        if st["features"]:
            L.append(f"`{text_bar(st['development']['percent'])}` **{st['development']['percent']}%** developed · "
                     f"{st['testing']['percent']}% testing & validation · {st['readiness']['percent']}% production ready"
                     + (f" · docs: [{Path(c['docs']).name}]({Path(c['docs']).name})" if c.get("docs") else ""))
        else:
            L.append("No current-release features; see future releases below.")
        if its:
            L += ["", "| Item | Implementation | Testing | Ready | Since | Notes |", "|---|---|---|---|---|---|"]
            L += [item_row(i) for i in its]
        tk = [i for i in stats["_tasks"] if i["category"] == c["id"]]
        fu = [i for i in stats["_future"] if i["category"] == c["id"]]
        if tk:
            L += ["", "Verification tasks: " + "; ".join(
                f"{i['title']} (`{i['id']}`) — {PROGRESS[i['progress']]}"
                + (f", blocked by: {i['blocked_by']}" if i.get("blocked_by") else "") for i in tk) + "."]
        if fu:
            L += ["", "Future releases (not counted): " + "; ".join(
                f"{i['title']} (`{i['id']}`" + (f", {IMPLEMENTATION[i['implementation']][0].lower()}"
                                                 if i["implementation"] != "not_started" else "") + ")"
                for i in fu) + "."]
    L += ["", "## Verification and release tasks", "",
          "Checks rather than features: their outcome is recorded in each feature's testing field and in the vendor "
          "matrix, so they are not counted again.", "",
          "| Task | Release | Progress | Notes |", "|---|---|---|---|"]
    L += [f"| {cell(i['title'])} <sub>`{i['id']}`</sub> | {RELEASES[i['release']]} | {PROGRESS[i['progress']]}"
          + (" (blocked)" if i.get("blocked_by") else "") + " | "
          + cell(((f"Blocked by: {i['blocked_by']} " if i.get("blocked_by") else "") + i.get("note", "")).strip()) + " |"
          for i in stats["_tasks"]]
    L += ["", "## Updating the roadmap", "",
          "1. Change the item in [`docs/roadmap.json`](roadmap.json) in the same commit as the work: "
          "`implementation`, `testing` (with `tests` or `evidence`), `readiness`, `release`, `since` and `note`. Add "
          "new items with a stable id (`area.name`) and do not add a second item for a feature that already has one.",
          "2. Run `python3 scripts/dev_status.py` and commit the regenerated files with it. CI (`lint`) fails when "
          "they are out of date or a claim lacks its evidence.",
          "3. **Reconciliation:** every feature commit (subject `vX.YY: …` or `feat…`) must either change "
          "`docs/roadmap.json` or carry a trailer `Roadmap: <item id>[, <item id>]` (or `Roadmap: none — <reason>`). "
          "CI checks this for every pull request and push "
          "([dev-status workflow](../.github/workflows/dev-status.yml)).",
          "4. A vendor moves to verified only through the [field validation](field-validation.md) procedure: change "
          "its profile in `app/netmon/vendors.py` and its `real_device` entry in the roadmap together (CI checks "
          "that they agree).", ""]
    return "\n".join(L)


def root_roadmap_md(stats: dict) -> str:
    o = stats["_overall"]
    return "\n".join([
        "# Roadmap", "",
        "<!-- Generated from docs/roadmap.json by scripts/dev_status.py. Do not edit by hand. -->", "",
        f"{headline(o)} — {o['features']} current-release features (v{stats['version']}, as of {stats['asOf']}).", "",
        "The full roadmap, with every feature's implementation, testing and readiness, is "
        "**[docs/ROADMAP.md](docs/ROADMAP.md)**. How the numbers are calculated: "
        "[docs/roadmap-methodology.md](docs/roadmap-methodology.md). Vendor support: "
        "[docs/vendor-compatibility.md](docs/vendor-compatibility.md). Source of truth: "
        "[docs/roadmap.json](docs/roadmap.json).", ""])


def vendor_md(stats: dict) -> str:
    rows = stats["_vrows"]
    v = stats["vendors"]
    yn = {"yes": "✅ yes", "no": "—", "pass": "✅ pass", "none": "—", "n/a": "n/a"}
    L = ["# Vendor compatibility matrix", "",
         "<!-- Generated from docs/roadmap.json and app/netmon/vendors.py by scripts/dev_status.py. -->", "",
         f"**{v['verified_on_hardware']} of {v['total']}** device profiles are verified on a real device; "
         f"{v['vendor_parser_unverified']} have a vendor parser that passes synthetic tests only; "
         f"{v['generic_unverified']} are generic profiles (flows, SNMP, syslog stored and categorized by keyword, no "
         "firewall decisions).", "",
         "Implementation and verification are separate columns. A parser that exists and passes tests is implemented, "
         "but it is **not** full support: field positions and export behaviour vary by firmware. A profile is "
         "verified only after the [field validation](field-validation.md) procedure passes on real hardware.", "",
         "| Device | Implementation | Parser tests (synthetic) | Lab validation | Real-device validation | Firewall decisions | Blocking adapter | Overall |",
         "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        impl = (f"vendor parser `{r['parser']}`" if r["implementation"] == "parser"
                else f"generic (`{r['parser']}` keyword categories)" if r["parser"] else "generic")
        L.append(f"| {r['name']} (`{r['id']}`) | {impl} | {yn[r['parser_tests']]} | {yn[r['lab']]} | "
                 f"{yn[r['real_device']]} | {'yes' if r['decisions'] else 'no'} | "
                 f"{r['enforcement'] or '—'}{' (fake firewall only)' if r['enforcement'] and r['real_device'] == 'no' else ''} | "
                 f"**{VENDOR_STATUS[r['status']]}** |")
    L += ["", "Notes:", ""]
    L += [f"- **{r['name']}**: {r['note']}" for r in rows if r["note"]]
    L += ["", "- *Parser tests* = a test module in `app/tests` exercises the parser by name with synthetic log lines "
          "written from the vendor's documented format.",
          "- *Lab validation* = checked against the vendor's software or hardware in a lab (none yet).",
          "- *Real-device validation* = the [field validation](field-validation.md) procedure passed on a real device.",
          "", "Per-protocol capabilities (NetFlow, IPFIX, sFlow, syslog transports, SNMP, parsed categories) are in "
          "[vendors.md](vendors.md). Roadmap items for vendor work: "
          "[roadmap → vendor compatibility](ROADMAP.md#firewall-and-network-vendor-compatibility).", ""]
    return "\n".join(L)


def readme_block(stats: dict) -> str:
    o = stats["_overall"]
    v = stats["vendors"]
    inc = len(stats["incomplete"])
    aw = len(stats["awaiting_verification"])
    return "\n".join([
        README_START,
        "<!-- Generated from docs/roadmap.json by scripts/dev_status.py. Do not edit by hand. -->",
        " ".join(f'<a href="docs/roadmap-methodology.md"><img src="docs/badges/{k}.svg" '
                 f'alt="{INDICATORS[k][0]}: {o[k]["percent"]}%"></a>' for k in INDICATORS), "",
        '<a href="docs/ROADMAP.md"><picture>',
        '  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">',
        f'  <img src="docs/dev-status.svg" alt="Development completion {o["development"]["percent"]}%, testing and '
        f'validation {o["testing"]["percent"]}%, production readiness {o["readiness"]["percent"]}%, with progress by '
        'category" width="880">',
        "</picture></a>", "",
        f"{headline(o)} — {o['features']} current-release features (v{stats['version']}, as of {stats['asOf']}). "
        f"{aw} implemented features await verification on real traffic; {inc} are not yet fully implemented; "
        f"{len(stats['_future'])} future-release items are not counted.", "",
        f"Vendors: **{v['verified_on_hardware']} of {v['total']}** verified on real hardware; "
        f"{v['vendor_parser_unverified']} vendor parsers and {v['generic_unverified']} generic profiles pass synthetic "
        "tests only.", "",
        "[Roadmap](docs/ROADMAP.md) · [How progress is measured](docs/roadmap-methodology.md) · "
        "[Vendor compatibility](docs/vendor-compatibility.md) · [Status JSON](docs/dev-status.json) · "
        "[Roadmap JSON](docs/roadmap.json)",
        README_END])


def outputs(data: dict, version: str, profiles: dict, readme: str) -> dict[str, str]:
    stats = compute(data, version, profiles)
    public = {k: v for k, v in stats.items() if not k.startswith("_")}
    if README_START not in readme or README_END not in readme:
        raise RoadmapError(f"README.md needs the {README_START} … {README_END} markers")
    a, rest = readme.split(README_START, 1)
    _, b = rest.split(README_END, 1)
    return {
        "docs/ROADMAP.md": roadmap_md(data, stats),
        "ROADMAP.md": root_roadmap_md(stats),
        "docs/vendor-compatibility.md": vendor_md(stats),
        "docs/dev-status.json": json.dumps(public, indent=2, ensure_ascii=False) + "\n",
        "docs/dev-status.svg": svg(stats, "light"),
        "docs/dev-status-dark.svg": svg(stats, "dark"),
        **{f"docs/badges/{k}.svg": badge(k, stats["indicators"][k]) for k in INDICATORS},
        "README.md": a + readme_block(stats) + b,
    }


# --------------------------------------------------------------------------------------------- reconciliation


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def reconcile(before: str, after: str, item_ids: set[str]) -> list[str]:
    """Problems with feature commits in before..after (empty list = fine)."""
    zero = not before or set(before) == {"0"}
    if not zero:
        try:
            git("cat-file", "-e", before + "^{commit}")
        except subprocess.CalledProcessError:
            zero = True
    if zero:  # new branch: compare with main
        base = ""
        for ref in ("origin/main", "main"):
            try:
                base = git("merge-base", ref, after).strip()
                break
            except subprocess.CalledProcessError:
                continue
        rng = [f"{base}..{after}"] if base else ["-1", after]
    else:
        rng = [f"{before}..{after}"]
    problems = []
    for sha in git("rev-list", "--no-merges", *rng).split():
        msg = git("log", "-1", "--format=%B", sha)
        subject = msg.splitlines()[0] if msg else ""
        if not FEATURE_SUBJECT.match(subject):
            continue
        files = git("diff-tree", "--no-commit-id", "--name-only", "-r", "--root", sha).split()
        if ROADMAP_JSON in files:
            continue
        m = TRAILER.search(msg)
        if not m:
            problems.append(f"{sha[:9]} {subject!r}: feature commit without a docs/roadmap.json change or a "
                            "'Roadmap: <item id>' trailer")
            continue
        val = m.group(1).strip()
        if val.lower().startswith("none"):
            if len(val) < 10:
                problems.append(f"{sha[:9]}: 'Roadmap: none' needs a reason")
            continue
        unknown = [x.strip() for x in val.split(",") if x.strip() not in item_ids]
        if unknown:
            problems.append(f"{sha[:9]}: unknown roadmap item(s) {', '.join(unknown)}")
    return problems


# --------------------------------------------------------------------------------------------- main


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if generated files are out of date")
    ap.add_argument("--reconcile", nargs=2, metavar=("BEFORE", "AFTER"))
    a = ap.parse_args(argv)
    try:
        data = load()
        if a.reconcile:
            problems = reconcile(*a.reconcile, {i["id"] for i in data["items"]})
            for p in problems:
                print(f"::error::{p}" if "GITHUB_ACTIONS" in os.environ else p)
            if problems:
                print("Roadmap reconciliation failed: update docs/roadmap.json or add a 'Roadmap:' trailer.")
                return 1
            print("Roadmap reconciliation: every feature commit is accounted for.")
            return 0
        files = outputs(data, app_version(), vendor_profiles(), read("README.md"))
    except RoadmapError as e:
        print(e, file=sys.stderr)
        return 2
    stale = [p for p, s in files.items() if not (ROOT / p).exists() or (ROOT / p).read_text(encoding="utf-8") != s]
    if a.check:
        if stale:
            print("Out of date (run python3 scripts/dev_status.py and commit): " + ", ".join(stale))
            return 1
        print("Development status files are current.")
        return 0
    for p in stale:
        (ROOT / p).parent.mkdir(parents=True, exist_ok=True)
        (ROOT / p).write_text(files[p], encoding="utf-8")
    i = json.loads(files["docs/dev-status.json"])["indicators"]
    print(f"development {i['development']}% · testing {i['testing']}% · readiness {i['readiness']}%; "
          + (f"updated {', '.join(stale)}" if stale else "nothing changed"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
