#!/usr/bin/env python3
"""m0nitor development status: validate docs/roadmap.json and generate everything derived from it.

    python3 scripts/dev_status.py               regenerate the files below
    python3 scripts/dev_status.py --check       exit 1 if a generated file is out of date (CI)
    python3 scripts/dev_status.py --reconcile BEFORE AFTER
                                                every feature commit in BEFORE..AFTER must update
                                                docs/roadmap.json or name its roadmap item

Generated from docs/roadmap.json (the one authoritative roadmap):
    docs/ROADMAP.md               the public roadmap
    ROADMAP.md                    root pointer with the headline numbers
    docs/vendor-compatibility.md  vendor implementation / parser test / lab / real-device matrix
    docs/dev-status.json          machine-readable status
    docs/dev-status.svg           status card, light
    docs/dev-status-dark.svg      status card, dark
    README.md                     the block between the dev-status markers

Standard library only. Output is deterministic (no timestamps beyond the roadmap's asOf), so regenerating an
unchanged roadmap changes nothing and CI never commits in a loop.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
ROADMAP_JSON = "docs/roadmap.json"

STATUSES = {  # order = display order; label, light colour, dark colour
    "complete": ("Complete", "#16A34A", "#4ADE80"),
    "awaiting_verification": ("Awaiting verification", "#7C3AED", "#A78BFA"),
    "partial": ("Partial", "#D97706", "#FBBF24"),
    "in_progress": ("In progress", "#0284C7", "#38BDF8"),
    "planned": ("Planned", "#8A9BB0", "#56677F"),
    "blocked": ("Blocked", "#DC2626", "#F87171"),
    "deferred": ("Deferred", "#D8E0EA", "#2A3A52"),
}
EVIDENCE = {
    "production": "in use on the reference deployment (OPNsense)",
    "staging": "checked on a staging copy against the reference deployment's real data",
    "lab": "measured in an isolated lab or benchmark stack",
    "ci": "automated tests with synthetic data only",
    "none": "no evidence yet",
}
VERIFIED_EVIDENCE = {"production", "staging", "lab"}
THEMES = {
    "light": {"bg": "#FFFFFF", "stroke": "#D8E0EA", "t": "#172033", "m": "#5B6B82", "k": "#EEF2F7"},
    "dark": {"bg": "#0D1117", "stroke": "#30363D", "t": "#E6EDF3", "m": "#8B949E", "k": "#21262D"},
}
GENERATED = ("docs/ROADMAP.md", "ROADMAP.md", "docs/vendor-compatibility.md", "docs/dev-status.json",
             "docs/dev-status.svg", "docs/dev-status-dark.svg")
README_START, README_END = "<!-- dev-status:start -->", "<!-- dev-status:end -->"
FEATURE_SUBJECT = re.compile(r"^(v\d+\.\d+\b|feat(\(|:|!))", re.I)
TRAILER = re.compile(r"^Roadmap:[ \t]*(.+)$", re.M | re.I)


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


def validate(data: dict, profiles: dict | None = None) -> None:
    errs = []
    if data.get("schema") != 1:
        errs.append("schema must be 1")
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
    seen = set()
    for it in data.get("items") or []:
        iid = it.get("id", "?")
        where = f"item {iid}"
        if iid in seen:
            errs.append(f"{where}: duplicate id")
        seen.add(iid)
        if not re.fullmatch(r"[a-z0-9]+(\.[a-z0-9-]+)+", iid):
            errs.append(f"{where}: id must look like area.name")
        if it.get("category") not in cat_ids:
            errs.append(f"{where}: unknown category {it.get('category')!r}")
        if not it.get("title"):
            errs.append(f"{where}: missing title")
        st, ev = it.get("status"), it.get("evidence")
        if st not in STATUSES:
            errs.append(f"{where}: unknown status {st!r}")
        if ev not in EVIDENCE:
            errs.append(f"{where}: unknown evidence {ev!r}")
        if "since" in it and not re.fullmatch(r"v\d+\.\d+", str(it["since"])):
            errs.append(f"{where}: since must look like v1.23")
        if st == "complete":
            tooling = it.get("kind") == "tooling"
            if ev not in VERIFIED_EVIDENCE and not (tooling and ev == "ci"):
                errs.append(f"{where}: complete needs production, staging or lab evidence "
                            "(ci is enough only for kind=tooling); use awaiting_verification")
        if st == "awaiting_verification" and ev in VERIFIED_EVIDENCE:
            errs.append(f"{where}: verified evidence ({ev}) on an item awaiting verification")
        if st == "blocked" and not it.get("blocked_by"):
            errs.append(f"{where}: blocked needs blocked_by")
        if st == "deferred" and not it.get("note"):
            errs.append(f"{where}: deferred needs a note saying why")
        if st in ("planned", "deferred", "blocked") and ev in VERIFIED_EVIDENCE:
            errs.append(f"{where}: {st} item cannot have verified evidence")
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


def tally(items) -> dict:
    counts = {s: 0 for s in STATUSES}
    for it in items:
        counts[it["status"]] += 1
    total = len(items)
    counted = total - counts["deferred"]
    pct = (100 * counts["complete"] // counted) if counted else 0  # floor: never overstate
    return {"complete": counts["complete"], "counted": counted, "total": total, "percent": pct, "counts": counts}


def vendor_rows(data: dict, profiles: dict) -> list[dict]:
    rows = []
    for v in data["vendors"]:
        p = profiles[v["id"]]
        impl = "generic" if p["status"].lower() == "generic" or not p["parser"] else "parser"
        tested = parser_tested(p["parser"])
        if v["real_device"] == "yes" and tested:
            status = "complete"  # verified on hardware and covered by tests
        elif tested:
            status = "awaiting_verification"  # a parser that passes synthetic tests is never full support
        else:
            status = "partial"  # no tested parser: flows, SNMP and raw syslog only
        rows.append({"id": v["id"], "name": p["name"], "profile": p["status"].upper(), "implementation": impl,
                     "parser": p["parser"], "parser_tests": "pass" if tested else ("n/a" if impl == "generic" else "none"),
                     "lab": v["lab"], "real_device": v["real_device"], "decisions": bool(p["decisions"]),
                     "enforcement": p["response"] or "", "status": status, "note": v.get("note", "")})
    return rows


def compute(data: dict, version: str, profiles: dict) -> dict:
    items = data["items"]
    overall = tally(items)
    cats = []
    for c in data["categories"]:
        t = tally([i for i in items if i["category"] == c["id"]])
        cats.append({"id": c["id"], "title": c["title"], "short": c["short"], **t})
    vrows = vendor_rows(data, profiles)
    vsum = {"complete": sum(1 for r in vrows if r["status"] == "complete"),
            "parser": sum(1 for r in vrows if r["status"] != "complete" and r["implementation"] == "parser"),
            "generic": sum(1 for r in vrows if r["status"] != "complete" and r["implementation"] == "generic")}
    return {
        "schema": 1, "project": "m0nitor", "version": version, "asOf": data["asOf"], "source": ROADMAP_JSON,
        "method": "Only items with status complete count, and complete needs production, staging or lab evidence "
                  "(CI evidence only for tooling). Deferred items are excluded from the denominator. Percentages "
                  "are rounded down.",
        "overall": {k: overall[k] for k in ("complete", "counted", "total", "percent")},
        "counts": {STATUSES[s][0]: n for s, n in overall["counts"].items()},
        "categories": [{k: c[k] for k in ("id", "title", "complete", "counted", "total", "percent")}
                       | {"counts": {STATUSES[s][0]: n for s, n in c["counts"].items() if n}} for c in cats],
        "vendors": {"total": len(vrows), "verified_on_hardware": vsum["complete"],
                    "vendor_parser_unverified": vsum["parser"], "generic_unverified": vsum["generic"],
                    "rows": [{k: r[k] for k in ("id", "name", "profile", "implementation", "parser_tests", "lab",
                                                "real_device", "status")} for r in vrows]},
        "_cats": cats, "_overall": overall, "_vrows": vrows,
    }


# --------------------------------------------------------------------------------------------- rendering


def _w(text: str, size: float) -> float:
    """Rough text width for layout (average glyph ~0.56 em)."""
    return len(text) * size * 0.56


def svg(stats: dict, theme: str) -> str:
    th = THEMES[theme]
    col = {s: v[1 if theme == "light" else 2] for s, v in STATUSES.items()}
    W, X0, BW = 880, 24, 832
    cats = stats["_cats"]
    rows = (len(cats) + 1) // 2
    top = 184
    H = top + rows * 24 + 30
    o = stats["_overall"]
    desc = (f"m0nitor v{stats['version']}: {o['percent']}% complete, {o['complete']} of {o['counted']} roadmap items "
            f"verified complete. " + ", ".join(f"{STATUSES[s][0]} {n}" for s, n in o["counts"].items()) + ".")
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
           f'aria-labelledby="title desc">',
           '<title id="title">m0nitor development status</title>', f'<desc id="desc">{escape(desc)}</desc>',
           '<style>text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}'
           f'.t{{fill:{th["t"]}}}.m{{fill:{th["m"]}}}.k{{fill:{th["k"]}}}</style>',
           f'<rect x="0.5" y="0.5" width="{W - 1}" height="{H - 1}" rx="8" fill="{th["bg"]}" stroke="{th["stroke"]}"/>',
           f'<text class="t" x="{X0}" y="38" font-size="18" font-weight="600">m0nitor development status</text>',
           f'<text class="m" x="{W - 24}" y="38" font-size="13" text-anchor="end">v{escape(stats["version"])} · '
           f'roadmap as of {escape(stats["asOf"])}</text>',
           f'<text class="t" x="{X0}" y="80" font-size="30" font-weight="700">{o["percent"]}%</text>',
           f'<text class="m" x="{X0 + _w(str(o["percent"]) + "%", 30) + 14:.0f}" y="78" font-size="14">'
           f'{o["complete"]} of {o["counted"]} roadmap items verified complete'
           + (f' · {o["counts"]["deferred"]} deferred not counted' if o["counts"]["deferred"] else "") + '</text>']

    def bar(x, y, w, h, counts, total, label=""):
        parts = [f'<rect class="k" x="{x}" y="{y}" width="{w}" height="{h}" rx="{h / 2:g}"/>']
        cx = float(x)
        for s, n in counts.items():
            if not n or not total:
                continue
            sw = w * n / total
            parts.append(f'<rect x="{cx:.1f}" y="{y}" width="{sw:.1f}" height="{h}" fill="{col[s]}">'
                         f'<title>{escape(label)}{STATUSES[s][0]}: {n}</title></rect>')
            cx += sw
        return parts

    out += bar(X0, 94, BW, 14, o["counts"], o["total"])
    x = X0
    for s, (lab, _, _) in STATUSES.items():
        n = o["counts"][s]
        out.append(f'<rect x="{x}" y="122" width="10" height="10" rx="2" fill="{col[s]}"/>')
        out.append(f'<text class="t" x="{x + 15}" y="131" font-size="12.5">{lab} <tspan font-weight="600">{n}</tspan></text>')
        x += 15 + _w(f"{lab} {n}", 12.5) + 20
    out.append(f'<text class="t" x="{X0}" y="166" font-size="14" font-weight="600">By category</text>')
    out.append(f'<text class="m" x="{W - 24}" y="166" font-size="12" text-anchor="end">verified complete / counted items</text>')
    colw = 404
    for i, c in enumerate(cats):
        cx = X0 + (i // rows) * (colw + 24)
        cy = top + (i % rows) * 24
        out.append(f'<text class="t" x="{cx}" y="{cy + 9}" font-size="12">{escape(c["short"])}</text>')
        out += bar(cx + 176, cy + 1, 150, 9, c["counts"], c["total"], c["title"] + " — ")
        out.append(f'<text class="m" x="{cx + colw}" y="{cy + 9}" font-size="12" text-anchor="end">'
                   f'{c["complete"]}/{c["counted"]} · {c["percent"]}%</text>')
    out.append(f'<text class="m" x="{X0}" y="{H - 12}" font-size="11">Only verified items count as complete. '
               'Generated from docs/roadmap.json by scripts/dev_status.py.</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def text_bar(pct: int, width: int = 20) -> str:
    full = pct * width // 100
    return "█" * full + "░" * (width - full)


def anchor(title: str) -> str:
    return re.sub(r"[^\w\- ]", "", title.lower()).strip().replace(" ", "-")


def status_line(counts: dict) -> str:
    return " · ".join(f"{STATUSES[s][0]} **{n}**" for s, n in counts.items())


def roadmap_md(data: dict, stats: dict) -> str:
    o = stats["_overall"]
    L = ["# m0nitor roadmap", "",
         "<!-- Generated from docs/roadmap.json by scripts/dev_status.py. Do not edit by hand. -->", "",
         "Not commitments; planned items are ordered roughly by value within each category. m0nitor is "
         "**pre-release**: it runs in production on the maintainer's network, there is no installer yet and interfaces "
         "may change between versions.", "",
         "<picture>", '  <source media="(prefers-color-scheme: dark)" srcset="dev-status-dark.svg">',
         f'  <img src="dev-status.svg" alt="Development status: {o["percent"]}% complete, {o["complete"]} of '
         f'{o["counted"]} roadmap items verified complete" width="880">', "</picture>", "",
         f"**{o['percent']}% complete**: {o['complete']} of {o['counted']} roadmap items verified complete "
         f"(v{stats['version']}, roadmap as of {stats['asOf']}).", "",
         status_line(o["counts"]), "",
         "Related: [vendor compatibility matrix](vendor-compatibility.md) · [field validation](field-validation.md) · "
         "[changelog](../CHANGELOG.md) · [investigation program record](improvement-plan.md) · "
         "machine-readable: [roadmap.json](roadmap.json), [dev-status.json](dev-status.json)", "",
         "## How status is decided", "",
         "| Status | Meaning |", "|---|---|",
         "| **Complete** | Built **and verified**: in use on the reference deployment, checked against its real data on "
         "staging, or measured in a lab. Test, CI and documentation tooling may be verified by CI alone. |",
         "| **Awaiting verification** | Built and covered by automated tests with synthetic data, but not yet checked "
         "on real traffic or hardware. |",
         "| **Partial** | Part of it works and is verified; the rest is missing or unverified (the note says which). |",
         "| **In progress** | Being built now. |",
         "| **Planned** | Accepted, not started. |",
         "| **Blocked** | Cannot proceed until the named dependency is resolved. |",
         "| **Deferred** | Deliberately postponed; not counted in the percentage. |", "",
         "Only **Complete** counts towards completion: percent = complete ÷ (all items − deferred), rounded down. "
         "A vendor parser that passes its synthetic tests is *Awaiting verification*, never *Complete*: see the "
         "[vendor compatibility matrix](vendor-compatibility.md).", "",
         "Evidence: " + "; ".join(f"`{k}` = {v}" for k, v in EVIDENCE.items()) + ".", "",
         "## Progress by category", "",
         "| Category | Progress | Complete | Awaiting | Partial | Planned | Blocked | Deferred |",
         "|---|---|---|---|---|---|---|---|"]
    for c in stats["_cats"]:
        k = c["counts"]
        L.append(f"| [{c['title']}](#{anchor(c['title'])}) | `{text_bar(c['percent'], 10)}` {c['percent']}% | "
                 f"{c['complete']}/{c['counted']} | {k['awaiting_verification']} | {k['partial']} | "
                 f"{k['planned'] + k['in_progress']} | {k['blocked']} | {k['deferred']} |")
    L.append(f"| **Overall** | `{text_bar(o['percent'], 10)}` **{o['percent']}%** | **{o['complete']}/{o['counted']}** | "
             f"{o['counts']['awaiting_verification']} | {o['counts']['partial']} | "
             f"{o['counts']['planned'] + o['counts']['in_progress']} | {o['counts']['blocked']} | {o['counts']['deferred']} |")
    L += ["", "## Blocked and next to verify", ""]
    blocked = [i for i in data["items"] if i["status"] == "blocked"]
    for i in blocked:
        L.append(f"- **Blocked** — {i['title']} (`{i['id']}`): {i['blocked_by']}")
    L.append("- **Awaiting verification** — " + str(o["counts"]["awaiting_verification"]) +
             " items are built and tested but not yet checked on real traffic; the biggest groups are vendor parsers "
             "([field validation](field-validation.md)), optional notification channels and the Zeek sensor.")
    for c in data["categories"]:
        its = [i for i in data["items"] if i["category"] == c["id"]]
        st = next(x for x in stats["_cats"] if x["id"] == c["id"])
        L += ["", f"## {c['title']}", "",
              f"`{text_bar(st['percent'])}` **{st['percent']}%** — {st['complete']} of {st['counted']} verified complete"
              + (f" · docs: [{Path(c['docs']).name}]({Path(c['docs']).name})" if c.get("docs") else ""), "",
              "| Item | Status | Evidence | Since | Notes |", "|---|---|---|---|---|"]
        for i in its:
            note = i.get("note", "")
            if i["status"] == "blocked":
                note = (f"Blocked by: {i['blocked_by']} " + note).strip()
            L.append(f"| {i['title']} <sub>`{i['id']}`</sub> | {STATUSES[i['status']][0]} | {i['evidence']} | "
                     f"{i.get('since', '')} | {note.replace('|', '/')} |")
    L += ["", "## Updating the roadmap", "",
          "1. Change the item in [`docs/roadmap.json`](roadmap.json) in the same commit as the work: its `status`, "
          "`evidence`, `since` and `note`. Add new items with a stable id (`area.name`).",
          "2. Run `python3 scripts/dev_status.py` and commit the regenerated files with it. CI (`lint`) fails when "
          "they are out of date.",
          "3. **Reconciliation:** every feature commit (subject `vX.YY: …` or `feat…`) must either change "
          "`docs/roadmap.json` or carry a trailer `Roadmap: <item id>[, <item id>]` (or `Roadmap: none — <reason>`). "
          "CI checks this for every pull request and push "
          "([dev-status workflow](../.github/workflows/dev-status.yml)).",
          "4. A vendor moves to verified only through the [field validation](field-validation.md) procedure: change "
          "its profile in `app/netmon/vendors.py` and its `real_device` entry in the roadmap together (CI checks "
          "that they agree).", "",
          "Previous roadmap items (authentication events view, IDS and firewall-log detection-test scenarios, server "
          "page DNS card, LibreNMS and NetBox adapters, certificate-expiry exposure checks, health notifications, "
          "installer and restore drill) are all carried over above.", ""]
    return "\n".join(L)


def root_roadmap_md(stats: dict) -> str:
    o = stats["_overall"]
    return "\n".join([
        "# Roadmap", "",
        "<!-- Generated from docs/roadmap.json by scripts/dev_status.py. Do not edit by hand. -->", "",
        f"**{o['percent']}% complete** — {o['complete']} of {o['counted']} roadmap items verified complete "
        f"(v{stats['version']}, as of {stats['asOf']}).", "",
        "The full roadmap, with every item's status and evidence, is **[docs/ROADMAP.md](docs/ROADMAP.md)**. "
        "Vendor support: [docs/vendor-compatibility.md](docs/vendor-compatibility.md). "
        "Source of truth: [docs/roadmap.json](docs/roadmap.json).", ""])


def vendor_md(stats: dict) -> str:
    rows = stats["_vrows"]
    v = stats["vendors"]
    yn = {"yes": "✅ yes", "no": "—", "pass": "✅ pass", "none": "—", "n/a": "n/a"}
    L = ["# Vendor compatibility matrix", "",
         "<!-- Generated from docs/roadmap.json and app/netmon/vendors.py by scripts/dev_status.py. -->", "",
         f"**{v['verified_on_hardware']} of {v['total']}** device profiles are verified on a real device; "
         f"{v['vendor_parser_unverified']} have a vendor parser that passes synthetic tests only; "
         f"{v['generic_unverified']} are generic profiles (flows, SNMP, syslog stored and categorized by keyword, no "
         "firewall decisions). Every unverified profile is *Awaiting verification*.", "",
         "A parser that exists and passes tests is **not** full support: field positions and export behaviour vary "
         "by firmware. A profile becomes *Complete* only after the [field validation](field-validation.md) "
         "procedure passes on real hardware.", "",
         "| Device | Implementation | Parser tests (synthetic) | Lab validation | Real-device validation | Firewall decisions | Blocking adapter | Overall |",
         "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        impl = (f"vendor parser `{r['parser']}`" if r["implementation"] == "parser"
                else f"generic (`{r['parser']}` keyword categories)" if r["parser"] else "generic")
        L.append(f"| {r['name']} (`{r['id']}`) | {impl} | {yn[r['parser_tests']]} | {yn[r['lab']]} | "
                 f"{yn[r['real_device']]} | {'yes' if r['decisions'] else 'no'} | "
                 f"{r['enforcement'] or '—'}{' (fake firewall only)' if r['enforcement'] and r['real_device'] == 'no' else ''} | "
                 f"**{STATUSES[r['status']][0]}** |")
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
    lowest = sorted(stats["_cats"], key=lambda c: (c["percent"], c["title"]))[:3]
    return "\n".join([
        README_START,
        "<!-- Generated from docs/roadmap.json by scripts/dev_status.py. Do not edit by hand. -->",
        '<a href="docs/ROADMAP.md"><picture>',
        '  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">',
        f'  <img src="docs/dev-status.svg" alt="Development status: {o["percent"]}% complete, {o["complete"]} of '
        f'{o["counted"]} roadmap items verified complete, with progress by category" width="880">',
        "</picture></a>", "",
        f"**{o['percent']}% complete** — {o['complete']} of {o['counted']} roadmap items verified complete "
        f"(v{stats['version']}, as of {stats['asOf']}). {status_line(o['counts'])}.", "",
        f"Vendors: **{v['verified_on_hardware']} of {v['total']}** verified on real hardware; "
        f"{v['vendor_parser_unverified']} vendor parsers and {v['generic_unverified']} generic profiles pass synthetic "
        "tests only. Least complete: "
        + ", ".join(f"{c['title']} {c['percent']}%" for c in lowest) + ".", "",
        "[Roadmap](docs/ROADMAP.md) · [Vendor compatibility](docs/vendor-compatibility.md) · "
        "[Status JSON](docs/dev-status.json) · [Roadmap JSON](docs/roadmap.json)",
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
                print(f"::error::{p}" if "GITHUB_ACTIONS" in __import__("os").environ else p)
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
        (ROOT / p).write_text(files[p], encoding="utf-8")
    s = json.loads(files["docs/dev-status.json"])["overall"]
    print(f"{s['percent']}% complete ({s['complete']}/{s['counted']}); "
          + (f"updated {', '.join(stale)}" if stale else "nothing changed"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
