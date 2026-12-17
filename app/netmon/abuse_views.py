"""Security → Abuse list: the addresses netmon/abuse.py collected, with their evidence, overrides, export and the
token-protected plain-text feed for firewalls. Viewing and export: viewer (limited to the user's firewalls).
Overrides and removal: analyst with access to every firewall (they change the shared list). Settings and the feed
token: admin."""
import base64
import csv
import hashlib
import io
import json
import logging
import re
import time
from urllib.parse import quote

from fastapi import Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

from . import abuse as A
from . import access
from .admin import SECURITY_TABS, tabs
from .core import audit, set_state
from .ux import fmt_local
from .views import blocks
from .web import BRAND, ROLES, app, cfg, ch, notifier, check_csrf, conn, csrf_field, e, need, need_all_sites, page, site_name, user_of

PATH = "/netmon/abuse"
STATES = {"listed": ("Listed", "s-critical"), "held_back": ("Held back", "s-warning"), "excluded": ("Excluded", "s-muted")}
PAGE_SIZE = 200
VIEWS = {k: k for k in (*STATES, "all")}
QCHARS = {c: c for c in "0123456789abcdef:."}
_feed_cache: dict = {"t": 0.0, "body": ""}
_high_cache: dict = {"t": 0.0, "body": ""}     # the high-threat feed: shorter cache, it is the fast one
HIGH_CACHE_S = 20
FEED_PREFIX = "/netmon/feed/abuse/"
_TOKEN_IN_PATH = re.compile(re.escape(FEED_PREFIX) + r"[^/?\s\"]*")   # keeps a trailing /high visible


class _RedactFeedToken(logging.Filter):
    """The feed URL carries its token: keep it out of the access log (uvicorn logs every request path)."""

    def filter(self, record):
        if isinstance(record.args, tuple):
            record.args = tuple(_TOKEN_IN_PATH.sub(FEED_PREFIX + "<redacted>", a) if isinstance(a, str) else a for a in record.args)
        return True


logging.getLogger("uvicorn.access").addFilter(_RedactFeedToken())

def _cc(ip):
    try:
        return blocks().geo.cc(ip) or ""
    except Exception:
        return ""


def _rows(req, state="listed", q=""):
    rows = A.entries(conn, None if access.allowed() is None else sorted(access.allowed()))
    if state != "all":
        rows = [r for r in rows if r["state"] == state]
    if q:
        rows = [r for r in rows if q in r["address"]]
    return rows


def _utc(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def evidence_lines(r) -> list:
    """(timestamp, reason) per evidence entry, newest first."""
    return [(x["ts"], x["why"]) for x in reversed(json.loads(r["evidence"] or "[]")) if x.get("why")]


def _why_html(r):
    lines = evidence_lines(r)
    links = {int(i) for i in json.loads(r["findings"])}
    items = "".join(f"<li><span class='mono'>{e(fmt_local(ts))}</span> {e(why)}</li>" for ts, why in lines)
    finds = " ".join(f"<a href='/netmon/alert/{i}'>#{i}</a>" for i in sorted(links))
    held = "<div class='warnline'>Held back: also exchanges normal traffic with your network.</div>" if r["state"] == "held_back" else ""
    if not lines:
        return held
    head = e(lines[0][1]) if len(lines[0][1]) < 90 else e(lines[0][1][:88]) + "…"
    return (f"{held}<details><summary>{head} ({len(lines)})</summary><ul class='plain'>{items}</ul>"
            + (f"<div>Findings: {finds}</div>" if finds else "") + "</details>")


def source(r) -> str:
    """'netmon (automatic)' when this app's own detection added the address, 'alice (manual)' for a user's override."""
    return f"{r['added_by']} (manual)" if r.get("added_by") else f"{BRAND} (automatic)"


def _row_html(r, can_edit, csrf):
    label, cls = STATES[r["state"]]
    acts = ""
    if can_edit:
        acts = (f"<form method=post action='{PATH}/override' class='inline'>{csrf}<input type=hidden name=target value='{e(r['address'])}'>"
                + ("<input type=hidden name=action value='include'><button class='link'>List anyway</button>" if r["state"] == "held_back" else
                   "<input type=hidden name=action value='exclude'><button class='link'>Exclude</button>" if r["state"] == "listed" else "")
                + f"</form> <form method=post action='{PATH}/remove' class='inline'>{csrf}<input type=hidden name=address value='{e(r['address'])}'>"
                  "<button class='link' title='Delete the record; it comes back if the address is seen again'>Remove</button></form>")
    return (f"<tr><td class='mono'>{e(r['address'])}</td><td>{e(_cc(r['address']))}</td><td><span class='sev {cls}'>{label}</span></td>"
            f"<td class='small'>{_why_html(r)}</td><td class='num'>{r['attempts']:,}</td><td class='num'>{r['ports']:,}</td>"
            f"<td class='small'>{e(fmt_local(r['added_at']))}<br><span class='muted'>by {e(source(r))}</span></td><td class='small'>{e(fmt_local(r['first_seen']))}</td><td class='small'>{e(fmt_local(r['last_seen']))}</td>"
            f"<td class='small'>{e(site_name(r['site']))}</td><td class='small'>{acts}</td></tr>")


def _table(rows, can_edit, csrf, offset):
    shown = rows[offset:offset + PAGE_SIZE]
    if not shown:
        return "<p class='muted'>No addresses in this view.</p>"
    head = ("<tr><th>Address</th><th>Country</th><th>State</th><th>Why</th><th class='num' title='blocked new-connection attempts in the last "
            "collection window'>Attempts</th><th class='num'>Ports</th><th title='when and by whom the address was put on the list'>Added</th><th>First activity</th>"
            "<th>Last activity</th><th>Firewall</th><th></th></tr>")
    return f"<div class='wrap'><table class='tbl'>{head}{''.join(_row_html(r, can_edit, csrf) for r in shown)}</table></div>"


def _status_html():
    st, s = A.status(conn), A.settings(conn)
    if not s["enabled"]:
        return "<p class='muted small'>Collection is switched off (settings below).</p>"
    if not st:
        return "<p class='muted small'>The first collection pass has not run yet.</p>"
    if not st.get("ok"):
        return f"<p class='warnline small'>Last pass {e(fmt_local(st.get('at')))} failed: {e(st.get('error', ''))}</p>"
    return (f"<p class='muted small'>Last pass {e(fmt_local(st['at']))} ({st['seconds']} s): {st['scans']:,} scanning sources "
            f"({st['held_back']:,} held back), {st['findings']:,} from findings, {st['expired']:,} expired.</p>")


def _settings_card(req, csrf):
    s = A.settings(conn)
    chk = lambda k: "checked" if s[k] else ""  # noqa: E731
    num = lambda k, label: f"<label>{label}<input type=number name={k} value='{s[k]}' min={A.LIMITS[k][0]} max={A.LIMITS[k][1]}></label>"  # noqa: E731
    return f"""<section class="card"><div class="card-h"><h2>Collection settings</h2></div>
<form method=post action="{PATH}/settings" class="stackform">{csrf}
<label class=check><input type=checkbox name=enabled value=1 {chk('enabled')}> Collect</label>
<label class=check><input type=checkbox name=scans value=1 {chk('scans')}> Repeated blocked scans</label>
<label class=check><input type=checkbox name=findings value=1 {chk('findings')}> Security findings (blocked scanning, inbound IDS alerts, failed logins)</label>
<div class="grid2 even">{num('min_attempts', 'Minimum blocked attempts')}{num('min_ports', 'or minimum distinct ports')}
{num('window_hours', 'in a window of (hours)')}{num('expiry_days', 'Expire after (days without activity)')}
{num('interval_minutes', 'Collect every (minutes)')}
<label>High-threat feed: findings rated at least<select name=high_min_severity>{''.join(f"<option {'selected' if s['high_min_severity'] == v else ''}>{v}</option>" for v in A.HIGH_CHOICES)}</select></label></div>
<button>Save</button></form>
<form method=post action="{PATH}/run" class="inline">{csrf}<button>Run a pass now</button></form></section>"""


def _ca_pem():
    """m0nitor's own certificate authority (Caddy's internal CA), when the operator copied its public certificate to
    feed_ca_file: shown in the setup guide so the firewall can trust this server. Never shown if the file holds
    anything but certificates (a private key copied by mistake)."""
    path = str(cfg.get("feed_ca_file") or "/data/feed-ca.crt")
    try:
        with open(path) as f:
            pem = f.read(16384)
    except OSError:
        return "", ""
    if "PRIVATE KEY" in pem or not pem.lstrip().startswith("-----BEGIN CERTIFICATE-----"):
        return "", ""
    body = pem.split("-----BEGIN CERTIFICATE-----")[1].split("-----END CERTIFICATE-----")[0]
    try:
        fp = hashlib.sha256(base64.b64decode("".join(body.split()))).hexdigest().upper()
    except ValueError:
        return "", ""
    return pem.strip(), ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))


def _guide(base, token):
    """Step-by-step OPNsense setup: the firewall pulls both feeds itself (URL Table aliases) and blocks them."""
    url = f"{e(base)}{FEED_PREFIX}{e(token) if token else '&lt;token&gt;'}"
    pem, fp = _ca_pem()
    ca = (f"<p>Import this certificate (SHA-256 fingerprint <code class='small'>{e(fp)}</code>, also "
          f"<a href='{PATH}/ca.crt'>as a file</a>):</p><pre class='small'>{e(pem)}</pre>" if pem else
          "<p class='muted small'>If this monitor uses its own certificate authority (the default), copy that authority's public "
          "certificate to the data folder once so it is shown here: <code>sudo install -m 644 -o 10001 "
          "/opt/netmon/caddy/data/caddy/pki/authorities/local/root.crt /opt/netmon/data/feed-ca.crt</code>. "
          "Skip this step if the monitor's address has a publicly trusted certificate.</p>")
    return f"""<details class="guide" {'open' if token else ''}><summary><b>Set up OPNsense to pull and block (step by step)</b></summary>
<p class="small">The firewall pulls the lists itself; m0nitor never connects to it or changes its rules. The firewall keeps the last
list it pulled, so blocking continues if this monitor is down.</p>
<ol class="small">
<li><b>Trust this monitor's certificate.</b> System → Trust → Authorities → + → <i>Import an existing Certificate Authority</i>,
description <code>m0nitor local CA</code>. {ca}</li>
<li><b>High-threat alias</b> (fast, small). Firewall → Aliases → +: name <code>m0nitor_high</code>, type <i>URL Table (IPs)</i>,
refresh frequency 0 days 1 hour, content <code>{url}/high</code>. Save, Apply.</li>
<li><b>Full abuse-list alias</b> (optional, large). Same, name <code>m0nitor_abuse</code>, content <code>{url}</code>.</li>
<li><b>Refresh every 5 minutes</b> (near real time): System → Settings → Cron → +: minutes <code>*/5</code>, hours/days <code>*</code>,
command <i>Update and reload firewall aliases</i>. URL Table aliases refresh at most hourly on their own.</li>
<li><b>Check:</b> Firewall → Diagnostics → Aliases → pick the alias: the entries match the counts above. Here, the feed card shows
<i>Last pulled … from</i> the firewall's address. An empty alias usually means step 1 is missing (System → Log Files → General
shows the certificate error).</li>
<li><b>Block:</b> Firewall → Rules → WAN → +: action <b>Block</b>, direction in, IPv4+IPv6, protocol any, source
<code>m0nitor_high</code> (a second rule for <code>m0nitor_abuse</code> if you use it), destination any, Log on. Move the rules to the
<b>top</b> of the WAN rules (above port-forward and allow rules) and Apply. Several WANs: use a Floating rule instead.</li>
</ol>
<p class="note">Anyone listed loses access to everything you publish. A wrongly listed address: <i>Exclude</i> it here; it leaves
the feeds at once and the firewall at its next refresh.</p></details>"""


def _feed_card(req, csrf, token=None):
    info = A.feed_info(conn)
    base = notifier.base.rstrip("/")   # this monitor's public https address (as in alert links), not the internal one
    s = A.settings(conn)
    n_high, n_all = len(A.high_threats(conn, cfg)), len(A.listed_addresses(conn))

    def pulled(key):
        last, _ = A.get_state(conn, key, {})
        return f"{e(fmt_local(last.get('at')))} from {e(last.get('ip', ''))}" if last else "never"
    feeds = (f"<table class='tbl'><tr><th>Feed</th><th class='num'>Addresses</th><th>URL</th><th>Last pulled</th></tr>"
             f"<tr><td><b>High threats</b><div class='small muted'>inbound IDS and failed-login attackers rated {e(s['high_min_severity'])} "
             f"or above, from the findings as they are raised</div></td><td class='num'>{n_high:,}</td><td class='small mono'>…/feed/abuse/&lt;token&gt;/high</td>"
             f"<td class='small'>{pulled('abuse:feed:last:high')}</td></tr>"
             f"<tr><td><b>Full abuse list</b><div class='small muted'>every listed address, updated each collection pass</div></td>"
             f"<td class='num'>{n_all:,}</td><td class='small mono'>…/feed/abuse/&lt;token&gt;</td><td class='small'>{pulled('abuse:feed:last')}</td></tr></table>")
    if token:
        body = (f"<div class='banner'>Copy these URLs now; the token is shown only once.<br>High threats: <code class='key'>{e(base)}{FEED_PREFIX}{e(token)}/high</code>"
                f"<br>Full list: <code class='key'>{e(base)}{FEED_PREFIX}{e(token)}</code></div>")
    elif info.get("hash"):
        body = (f"<p>Feeds active since {e(fmt_local(info.get('created_at')))} (created by {e(info.get('created_by', ''))}). Both URLs use the same "
                "token; it is not shown again (replace it to get new URLs).</p>")
    else:
        body = "<p class='muted'>No feed yet. Create one to let firewalls pull the addresses as plain text.</p>"
    acts = f"<form method=post action='{PATH}/feed' class='inline'>{csrf}<button>{'Replace the token' if info.get('hash') else 'Create feed URLs'}</button></form>"
    if info.get("hash"):
        acts += f" <form method=post action='{PATH}/feed/revoke' class='inline'>{csrf}<button class='danger'>Revoke</button></form>"
    return f"""<section class="card"><div class="card-h"><h2>Feeds for firewalls</h2></div>{body}{feeds}{acts}
{_guide(base, token) if info.get('hash') or token else ''}
<p class="note">Each feed lists addresses one per line and needs only its URL: anyone who has it can read the list. Replace the
token if a URL leaks. Nothing is pushed to a firewall by m0nitor.</p></section>"""


def security_card() -> str:
    """The Abuse list tile on the Security page: how many addresses are listed and whether the feed is on. The count
    covers every firewall, so a user limited to some firewalls sees only the link."""
    st, feed = A.status(conn), "on" if A.feed_info(conn).get("hash") else "off"
    if access.restricted() or "listed" not in st:
        v = "<div class='v'>Open list</div>"
    else:
        v = f"<div class='v'>{int(st['listed']):,} listed</div>"
    return f"<a class='kpi link' href='{PATH}'><div class='k'>Abuse list</div>{v}<div class='s'>firewall feed {feed} · search, export →</div></a>"


def _overrides_card(can_edit, csrf):
    ov = A.overrides(conn)
    rows = "".join(f"<tr><td class='mono'>{e(t)}</td><td>{'Never list' if o['action'] == 'exclude' else 'List anyway'}</td><td class='small'>{e(o['note'])}</td>"
                   f"<td class='small'>{e(o['created_by'])} · {e(fmt_local(o['created_at']))}</td><td>"
                   + (f"<form method=post action='{PATH}/override/delete' class='inline'>{csrf}<input type=hidden name=target value='{e(t)}'><button class='link'>Delete</button></form>" if can_edit else "")
                   + "</td></tr>" for t, o in ov.items())
    add = (f"""<form method=post action="{PATH}/override" class="row">{csrf}<input name=target placeholder="address or range, e.g. 198.51.100.0/24" required>
<select name=action><option value=exclude>Never list</option><option value=include>List anyway</option></select>
<input name=note placeholder="reason" maxlength=200><button>Add</button></form>""" if can_edit else "")
    table = f"<div class='wrap'><table class='tbl'><tr><th>Address or range</th><th>Override</th><th>Reason</th><th>By</th><th></th></tr>{rows}</table></div>" if ov else "<p class='muted small'>No overrides.</p>"
    return f"<section class='card'><div class='card-h'><h2>Overrides</h2></div>{table}{add}</section>"


def _pager(n, state, q, offset):
    if n <= PAGE_SIZE:
        return ""
    nxt = offset + PAGE_SIZE
    prev = f"<a href='{PATH}?state={state}&q={quote(q)}&offset={max(0, offset - PAGE_SIZE)}'>← Previous</a> " if offset else ""
    more = f"<a href='{PATH}?state={state}&q={quote(q)}&offset={nxt}'>Next →</a>" if nxt < n else ""
    return f"<p class='small'>Showing {offset + 1:,}–{min(nxt, n):,} of {n:,}. {prev}{more}</p>"


def _toolbar(all_rows, state, q):
    counts = {k: sum(1 for x in all_rows if x["state"] == k) for k in STATES}
    seg = "".join(f"<a href='{PATH}?state={k}' class='{'on' if k == state else ''}'>{label} ({counts.get(k, len(all_rows)):,})</a>"
                  for k, label in (("listed", "Listed"), ("held_back", "Held back"), ("excluded", "Excluded"), ("all", "All")))
    return (f"<div class='toolbar'><div class='seg links'>{seg}</div><form method=get action='{PATH}' class='row'>"
            f"<input type=hidden name=state value='{e(state)}'><input name=q value='{e(q)}' placeholder='Find an address'><button>Find</button></form></div>")


INTRO = ("<p>External addresses that repeatedly probed or attacked your networks: inbound connection attempts the firewall "
         "blocked (above the thresholds below) and attackers named in security findings. Addresses that also exchange normal "
         "traffic with your network are <b>held back</b>, not listed: they are often users of a service you publish or servers "
         "you talk to. Evidence, not proof: addresses are shared and reassigned, so entries expire. <i>Added</i> says who put each "
         "address on the list: this app's own detection (automatic) or the user who listed it by hand.</p>")


def _page(req, state="listed", q="", offset=0, token=None, msg=""):
    _, r = user_of(req)
    full = not access.restricted()
    can_edit, is_admin = full and ROLES[r] >= ROLES["analyst"], full and ROLES[r] >= ROLES["admin"]
    csrf = csrf_field(req)
    all_rows = _rows(req, "all")
    rows = [x for x in all_rows if (state == "all" or x["state"] == state) and (not q or q in x["address"])]
    body = (tabs(SECURITY_TABS, PATH) + (f"<div class='banner'>{e(msg)}</div>" if msg else "")
            + f"<section class='card'><div class='card-h'><h2>Abuse list</h2><span class='small'><a href='{PATH}/export.csv?state={state}'>CSV</a> · "
              f"<a href='{PATH}/export.txt'>Plain text (listed)</a></span></div>{INTRO}{_status_html()}"
            + "</section>" + (_feed_card(req, csrf, token) if is_admin else "")   # the feed first: not below thousands of rows
            + "<section class='card'>" + _toolbar(all_rows, state, q) + _table(rows, can_edit, csrf, offset) + _pager(len(rows), state, q, offset) + "</section>"
            + _overrides_card(can_edit, csrf) + (_settings_card(req, csrf) if is_admin else ""))
    return page(req, "Security · Abuse list", body, "/netmon/security", scoped=False)


@app.get(PATH, response_class=HTMLResponse)
def abuse_page(req: Request, state: str = "listed", q: str = "", offset: int = 0, msg: str = ""):
    need(req, "viewer")
    # every request value shown on the page comes from a fixed table: the view and message by key, the search text
    # character by character (an address search needs only hex digits, ':' and '.')
    return _page(req, VIEWS.get(state, "listed"), "".join(QCHARS.get(c, "") for c in q.lower()[:64]), max(0, offset),
                 msg=MESSAGES.get(msg, ""))


MESSAGES = {
    "bad_target": "Not an address or range.",
    "include_single": "'List anyway' takes a single address.",
    "excluded": "Override saved: the address or range is never listed.",
    "included": "Override saved: the address is listed even though it has two-way traffic.",
    "override_deleted": "Override deleted.",
    "removed": "Record removed; it returns if the address is seen again. Use Exclude to keep it off the list.",
    "bad_number": "Numbers only.",
    "saved": "Settings saved; they apply from the next pass.",
    "ran": "Collection pass finished.",
    "revoked": "Feed revoked: the old URL no longer works.",
}


def _back(key: str):
    """Redirect to the list with a fixed message (a key, never user input in the URL)."""
    return RedirectResponse(f"{PATH}?msg={key if key in MESSAGES else ''}", 303)


@app.post(PATH + "/override")
def abuse_override(req: Request, target: str = Form(...), action: str = Form(...), note: str = Form(""), csrf: str = Form("")):
    u = need_all_sites(req, "analyst", "The abuse list")
    check_csrf(req, csrf)
    if action not in ("exclude", "include"):
        raise HTTPException(400)
    try:
        t = A.normalize_target(target)
    except ValueError:
        return _back("bad_target")
    if action == "include" and "/" in t:
        return _back("include_single")
    conn.execute("INSERT INTO abuse_overrides(target, action, note, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT(target) "
                 "DO UPDATE SET action=excluded.action, note=excluded.note, created_by=excluded.created_by, created_at=excluded.created_at",
                 (t, action, note.strip()[:200], u, time.time()))
    conn.commit()
    audit(conn, u, "abuse_override", {"target": t, "action": action, "note": note[:200]})
    _feed_cache["t"] = 0
    return _back("excluded" if action == "exclude" else "included")


@app.post(PATH + "/override/delete")
def abuse_override_delete(req: Request, target: str = Form(...), csrf: str = Form("")):
    u = need_all_sites(req, "analyst", "The abuse list")
    check_csrf(req, csrf)
    conn.execute("DELETE FROM abuse_overrides WHERE target=?", (target,))
    conn.commit()
    audit(conn, u, "abuse_override_deleted", {"target": target})
    _feed_cache["t"] = 0
    return _back("override_deleted")


@app.post(PATH + "/remove")
def abuse_remove(req: Request, address: str = Form(...), csrf: str = Form("")):
    u = need_all_sites(req, "analyst", "The abuse list")
    check_csrf(req, csrf)
    n = conn.execute("DELETE FROM abuse_ips WHERE address=?", (address,)).rowcount
    conn.commit()
    audit(conn, u, "abuse_removed", {"address": address, "rows": n})
    _feed_cache["t"] = 0
    return _back("removed")


@app.post(PATH + "/settings")
async def abuse_settings(req: Request):
    u = need_all_sites(req, "admin", "The abuse list")
    form = await req.form()
    check_csrf(req, str(form.get("csrf") or ""))
    vals: dict = {k: form.get(k) == "1" for k in ("enabled", "scans", "findings")}
    vals.update({k: str(form.get(k) or "") for k in A.LIMITS})
    vals["high_min_severity"] = str(form.get("high_min_severity") or "")
    try:
        s = A.save_settings(conn, vals, u)
    except ValueError:
        return _back("bad_number")
    audit(conn, u, "abuse_settings", s)
    return _back("saved")


@app.post(PATH + "/run")
def abuse_run(req: Request, csrf: str = Form("")):
    u = need_all_sites(req, "admin", "The abuse list")
    check_csrf(req, csrf)
    t0 = time.time()
    try:
        res = A.collect(conn, ch, cfg)
        set_state(conn, A.STATUS, {"ok": True, "at": t0, "seconds": round(time.time() - t0, 1), **res})
    except Exception as ex:
        conn.rollback()
        set_state(conn, A.STATUS, {"ok": False, "at": t0, "error": str(ex)[:300]})
    audit(conn, u, "abuse_run", {})
    _feed_cache["t"] = 0
    return _back("ran")


@app.post(PATH + "/feed", response_class=HTMLResponse)
def abuse_feed_create(req: Request, csrf: str = Form("")):
    u = need_all_sites(req, "admin", "The abuse feed")
    check_csrf(req, csrf)
    token = A.new_feed_token(conn, u)
    audit(conn, u, "abuse_feed_token", {"action": "created"})
    return _page(req, token=token)          # shown once, in this response only (never in a URL or redirect)


@app.post(PATH + "/feed/revoke")
def abuse_feed_revoke(req: Request, csrf: str = Form("")):
    u = need_all_sites(req, "admin", "The abuse feed")
    check_csrf(req, csrf)
    A.revoke_feed(conn, u)
    audit(conn, u, "abuse_feed_token", {"action": "revoked"})
    return _back("revoked")


def _export_rows(req, state):
    need(req, "viewer")
    return _rows(req, VIEWS.get(state, "listed"))


def _csv_cell(v):
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s      # no formula injection in spreadsheet apps


@app.get(PATH + "/export.csv")
def abuse_export_csv(req: Request, state: str = "listed"):
    rows = _export_rows(req, state)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["address", "country", "state", "added_at", "added_by", "first_activity", "last_activity", "reasons", "why", "attempts", "ports",
                "sample_ports", "peak_attempts", "firewall", "findings"])
    for r in rows:
        why = " | ".join(f"{_utc(ts)} {text}" for ts, text in evidence_lines(r))
        w.writerow([_csv_cell(x) for x in (r["address"], _cc(r["address"]), r["state"], _utc(r["added_at"]), source(r), _utc(r["first_seen"]),
                                           _utc(r["last_seen"]), " ".join(json.loads(r["reasons"])), why, r["attempts"], r["ports"],
                                           " ".join(str(p) for p in json.loads(r["sample_ports"])), r["peak_attempts"], r["site"],
                                           " ".join(str(i) for i in json.loads(r["findings"])))])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=abuse-list.csv",
                                                                     "Cache-Control": "no-store"})


@app.get(PATH + "/export.txt")
def abuse_export_txt(req: Request):
    need(req, "viewer")
    addrs = A.listed_addresses(conn, None if access.allowed() is None else sorted(access.allowed()))
    return PlainTextResponse("\n".join(addrs) + ("\n" if addrs else ""), headers={"Content-Disposition": "attachment; filename=abuse-list.txt",
                                                                                    "Cache-Control": "no-store"})


@app.get(FEED_PREFIX + "{token}")
def abuse_feed(req: Request, token: str):
    """Plain-text feed for firewalls (no session; the URL's token is the credential). Every firewall's listed addresses."""
    if not A.feed_ok(conn, token):
        raise HTTPException(404)
    now = time.time()
    if now - _feed_cache["t"] > 60:
        addrs = A.listed_addresses(conn)
        _feed_cache.update(t=now, body="\n".join(addrs) + ("\n" if addrs else ""))
    set_state(conn, "abuse:feed:last", {"at": now, "ip": req.headers.get("x-forwarded-for", "").split(",")[0].strip()
                                        or (req.client.host if req.client else "")})
    return PlainTextResponse(_feed_cache["body"], headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@app.get(FEED_PREFIX + "{token}/high")
def abuse_feed_high(req: Request, token: str):
    """The high-threat feed (same token): attackers from high-severity inbound findings, read as they are raised."""
    if not A.feed_ok(conn, token):
        raise HTTPException(404)
    now = time.time()
    if now - _high_cache["t"] > HIGH_CACHE_S:
        addrs = A.high_threats(conn, cfg, now)
        _high_cache.update(t=now, body="\n".join(addrs) + ("\n" if addrs else ""))
    set_state(conn, "abuse:feed:last:high", {"at": now, "ip": req.headers.get("x-forwarded-for", "").split(",")[0].strip()
                                             or (req.client.host if req.client else "")})
    return PlainTextResponse(_high_cache["body"], headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@app.get(PATH + "/ca.crt")
def abuse_ca(req: Request):
    """The public certificate of this monitor's own certificate authority, for the firewall's trust store."""
    need(req, "viewer")
    pem, _ = _ca_pem()
    if not pem:
        raise HTTPException(404)
    return Response(pem + "\n", media_type="application/x-pem-file", headers={"Content-Disposition": "attachment; filename=m0nitor-ca.crt"})
