// Wallboard renderer: tiles on a 12-column grid sized to fit the screen; one data fetch per (time range, firewall) the
// tiles use, per refresh. Every tile links to the page behind it. The editor (wallboard-edit.js) drives render() with
// { edit: true } and decorates the tiles through onBuild.
"use strict";
const WB = (() => {
  const { el, fmtBytes, fmtBps, fmtNum, ago, fmtTime, sev } = NM;
  let def = null, layout = null, node = null, timer = null, maps = {}, mode = {}, clocks = [];
  const built = [], cache = {};
  const rangeOf = (w) => w.range || layout.range, siteOf = (w) => w.site || layout.site || "all";
  const keyOf = (w) => `${rangeOf(w)}|${siteOf(w)}`;
  const H = (w, path, extra = {}) => { const p = new URLSearchParams(); const s = siteOf(w); if (s && s !== "all") p.set("site", s);
    p.set("range", rangeOf(w)); for (const [k, v] of Object.entries(extra)) p.set(k, v); return `${path}?${p}`; };
  const O = (w, k, d) => (w.opts && w.opts[k] !== undefined ? w.opts[k] : d);
  const lim = (w) => O(w, "limit", 8);
  const LINK = { kpi_in: "/netmon/#bw", kpi_out: "/netmon/#bw", kpi_volume: "/netmon/connections", kpi_servers: "/netmon/servers", kpi_peers: "/netmon/connections",
    kpi_countries: "/netmon/countries", kpi_flows: "/netmon/connections", kpi_capacity: "/netmon/settings/sites", kpi_alerts: "/netmon/security", capacity: "/netmon/settings/sites",
    kpi_health: "/netmon/settings", kpi_fw: "/netmon/firewall", kpi_ids: "/netmon/ids", clock: "/netmon/settings/sites", map: "/netmon/countries", flowmap: "/netmon/countries",
    security: "/netmon/security", bandwidth: "/netmon/", fw_timeline: "/netmon/firewall", top_servers: "/netmon/servers", top_orgs: "/netmon/connections",
    top_countries: "/netmon/countries", top_services: "/netmon/connections", top_used: "/netmon/connections", recent: "/netmon/connections",
    fw_sources: "/netmon/firewall", fw_ports: "/netmon/firewall", fw_lan: "/netmon/firewall", blocked_countries: "/netmon/countries", ids_sigs: "/netmon/ids", ids_recent: "/netmon/ids" };
  // which extra APIs a tile needs besides the overview
  const NEEDS = { fw_sources: "fw", fw_ports: "fw", fw_lan: "fw", fw_timeline: "fw", ids_sigs: "ids", ids_recent: "ids", blocked_countries: "countries" };
  const needsOf = (w) => w.type === "flowmap" && O(w, "blocks", true) ? "countries" : NEEDS[w.type];
  const KPIS = new Set(["clock", "text"]);
  const isKpi = (w) => w.type.startsWith("kpi_") || (KPIS.has(w.type) && w.h === 1);

  function kpi(body, v, s, cls) { body.replaceChildren(el("div", { class: `wbv ${cls || ""}` }, v), s ? el("div", { class: "wbs" }, s) : null); }
  const cnow = (d) => { const c = (d.counters || []).find((x) => x.ok && x.current); return c && Date.now() / 1000 - c.current.t < 60 ? c : null; };
  // current (counters) or window-average bandwidth, with the highest rate observed in the tile's window beside it
  function bw(b, d, w, dir) {
    const c = cnow(d), avg = d.summary[`${dir}_avg_bps`];
    const sc = c || (d.counters || []).find((x) => x.ok && x[`peak_${dir}_bps`] != null);
    const peak = sc && c ? sc[`peak_${dir}_bps`] : d.flow_series[`peak_${dir}_bps`];
    const max = peak != null ? el("span", { class: "wbmax", title: `Highest ${dir === "in" ? "inbound" : "outbound"} rate in the window (${c ? "interface counters" : "flow-estimated, per chart bucket"})` },
      el("small", { text: "MAX" }), fmtBps(peak)) : null;
    b.replaceChildren(el("div", { class: "wbvrow" }, el("div", { class: "wbv" }, fmtBps(c ? c.current[`${dir}_bps`] : avg)), max),
      el("div", { class: "wbs" }, c ? `now (counters) · avg ${fmtBps(avg)} · max in ${rangeOf(w)}` : `window avg · max in ${rangeOf(w)} · flow-estimated`));
  }
  const fwOff = (d) => !d.sources.fw.last, idsOff = (d) => !d.sources.ids.last;
  const capOf = (w) => ((NM.live() && NM.live().capacity) || []).filter((x) => siteOf(w) === "all" || x.id === siteOf(w));

  function clockTick(b, w) {
    const z = O(w, "zone", ""), secs = O(w, "seconds", false), now = new Date();
    const o = { hour: "2-digit", minute: "2-digit", ...(secs ? { second: "2-digit" } : {}) };
    let t, dt, zl;
    try { t = now.toLocaleTimeString([], { ...o, ...(z ? { timeZone: z } : {}) }); dt = now.toLocaleDateString([], z ? { timeZone: z } : {}); zl = z || NM.tz; }
    catch (_) { t = now.toLocaleTimeString([], o); dt = now.toLocaleDateString(); zl = `${NM.tz} (unknown zone “${z}”)`; }
    const s = (def.sites || []).find((x) => x.id === siteOf(w)) || (def.sites || [])[0];
    kpi(b, t, `${dt} · ${zl}${s ? ` · ${siteOf(w) === "all" && def.sites.length > 1 ? "all firewalls" : s.name}` : ""}`);
  }

  const R = {
    kpi_in: (b, d, w) => bw(b, d, w, "in"),
    kpi_out: (b, d, w) => bw(b, d, w, "out"),
    kpi_volume: (b, d) => kpi(b, `↓ ${fmtBytes(d.summary.in_b)}  ↑ ${fmtBytes(d.summary.out_b)}`, `${fmtNum(d.summary.flows)} flow records`),
    kpi_servers: (b, d) => kpi(b, fmtNum(d.summary.servers), `${fmtNum(d.summary.peers)} remote addresses · ${fmtNum(d.summary.countries)} countries`),
    kpi_peers: (b, d) => kpi(b, fmtNum(d.summary.peers), "distinct Internet addresses"),
    kpi_countries: (b, d) => { const top = d.countries.find((c) => c.cc !== "??"); kpi(b, fmtNum(d.summary.countries), top ? `busiest: ${top.name} (${fmtBytes(top.in_b + top.out_b)})` : "with traffic"); },
    kpi_flows: (b, d) => kpi(b, fmtNum(d.summary.flows), `flow records · ${d.scope.describe || d.scope.range}`),
    kpi_capacity: (b, d, w) => { const L = capOf(w).map((s) => ({ s, p: Math.max(s.down_mbps ? s.in_bps / (s.down_mbps * 1e6) : 0, s.up_mbps ? s.out_bps / (s.up_mbps * 1e6) : 0) }))
        .filter((x) => x.s.down_mbps || x.s.up_mbps).sort((a, c) => c.p - a.p);
      if (!L.length) return kpi(b, "Not set", "set WAN capacity in Settings → Firewalls", "na");
      const p = L[0].p; kpi(b, `${Math.round(p * 100)} %`, `${L[0].s.name} · busiest direction now`, p >= 0.9 ? "bad" : ""); },
    kpi_alerts: (b, d) => { const A = d.alert_summary.security; kpi(b, String(A.high + A.medium + A.low), el("span", {}, sev("high"), ` ${A.high} `, sev("medium"), ` ${A.medium} `, sev("low"), ` ${A.low}`), A.high ? "bad" : ""); },
    kpi_health: (b, d) => { const a = d.collection.age, ok = a != null && a < 120;
      kpi(b, el("span", { class: `sev s-${ok ? "good" : "critical"}`, text: ok ? "● Healthy" : "✕ Delayed" }), `flows ${ago(a)} · logs ${d.sources.fw.last ? "on" : "off"} · IDS ${d.sources.ids.last ? "on" : "off"}`); },
    kpi_fw: (b, d) => !fwOff(d) ? kpi(b, fmtNum(d.sources.fw.blocks24), "blocked in 24 h (firewall logs)") : kpi(b, "Not connected", "firewall logs — counts unavailable", "na"),
    kpi_ids: (b, d) => !idsOff(d) ? kpi(b, fmtNum(d.sources.ids.alerts24), "Suricata alerts in 24 h") : kpi(b, "Not connected", "Suricata IDS", "na"),
    clock: (b, d, w) => clockTick(b, w),
    text: (b, d, w) => { b.replaceChildren(el("div", { class: `wbtext sz-${O(w, "size", "m")} al-${O(w, "align", "left")}`, text: O(w, "text", "") || (mode.edit ? "Add text in the tile settings" : "") })); },
    map: (b, d, w) => { let m = maps[w._k]; if (!m || !b.contains(m.node)) { b.replaceChildren(); const n = el("div", { class: "map" }); b.append(n);
        m = maps[w._k] = { node: n, map: NMMap.create(n, { onSelect: (cc) => { if (!mode.edit) location.href = H(w, `/netmon/countries/${cc}`); } }) }; }
      m.map.setDir(O(w, "dir", "both")); m.map.setShade(O(w, "shade", "bytes"));
      m.map.render({ countries: d.countries, alerts: d.alert_countries, sites: d.sites, home: d.home, span: d.scope.span }); },
    flowmap: (b, d, w, x) => { let m = maps[w._k]; if (!m || !b.contains(m.node)) { b.replaceChildren(); const n = el("div", { class: "fmwrap" }); b.append(n);
        m = maps[w._k] = { node: n, map: NMFlow.create(n, { onSelect: (cc) => { if (!mode.edit) location.href = H(w, `/netmon/countries/${cc}`); } }) }; }
      const o = { ...(w.opts || {}) };
      m.map.render({ ...d, blocks: o.blocks && x.countries ? x.countries.blocks : null }, o); },
    security: (b, d, w) => NM.alertList(b, d.alerts, { limit: lim(w), empty: "No open findings", ack: false }),
    capacity: (b, d, w) => NM.meters(b, capOf(w)),
    bandwidth: (b, d) => { const c = (d.counters || []).find((x) => x.points && x.points.some((p) => p.in_bps != null));
      const n = el("div", { class: "chart fill" }); b.replaceChildren(n);
      NM.lineChart(n, c ? c.points : d.flow_series.points, [{ key: "in_bps", cls: "in", label: "Inbound" }, { key: "out_bps", cls: "out", label: "Outbound" }],
        { unavailableBefore: c ? c.first_sample : d.collection.first, height: b.clientHeight - 20 });
      b.append(el("div", { class: "wbs", text: c ? "WAN interface counters" : "flow-estimated" })); },
    fw_timeline: (b, d, w, x) => { if (fwOff(d)) return NM.state(b, "empty", "Firewall logs not connected"); if (!x.fw) return;
      const n = el("div", { class: "chart fill" }); b.replaceChildren(n);
      NM.lineChart(n, x.fw.series.map((r) => ({ t: +r.t, blocked: +r.blocked, passed: +r.passed })),
        [{ key: "blocked", cls: "out", label: "Blocked" }, { key: "passed", cls: "in", label: "Allowed (logged)" }], { height: b.clientHeight - 20, fmt: fmtNum });
      b.append(el("div", { class: "wbs", text: `events per ${Math.round(x.fw.scope.bucket / 60) || 1} min · firewall logs` })); },
    top_servers: (b, d, w) => NM.rank(b, d.servers.slice(0, lim(w)).map((h) => ({ ...h, in_b: h.rx, out_b: h.tx })), { label: (h) => h.name || h.ip, link: (h) => H(w, `/netmon/servers/${h.ip}`) }),
    top_orgs: (b, d, w) => NM.rank(b, d.orgs.slice(0, lim(w)), { label: (o) => o.asname || `AS${o.asn}`, link: (o) => H(w, "/netmon/connections", { asn: o.asn }) }),
    top_countries: (b, d, w) => NM.rank(b, d.countries.slice(0, lim(w)), { label: (c) => c.name, link: (c) => H(w, `/netmon/countries/${c.cc}`) }),
    top_services: (b, d, w) => NM.rank(b, d.services.exposed.slice(0, lim(w)).map((s) => ({ ...s, in_b: s.b, out_b: 0 })), { label: (s) => `${s.name} ${s.proto}/${s.port}`, value: (s) => `${fmtNum(s.clients)} clients`, link: (s) => H(w, `/netmon/servers/${s.ip}`), empty: "No exposed services in this window" }),
    top_used: (b, d, w) => NM.rank(b, (d.services.outbound || []).slice(0, lim(w)).map((s) => ({ ...s, in_b: s.b, out_b: 0 })), { label: (s) => `${s.svc || "port"} ${s.proto}/${s.port}`, value: (s) => `${fmtNum(s.servers)} devices`, link: (s) => H(w, "/netmon/connections", { port: s.port }) }),
    recent: (b, d, w) => NM.convTable(b, d.recent.rows.slice(0, lim(w))),
    fw_sources: (b, d, w, x) => x.fw ? NM.rank(b, x.fw.top_sources.slice(0, lim(w)).map((r) => ({ ...r, in_b: +r.n, out_b: 0 })), { label: (r) => r.name || r.ip, value: (r) => fmtNum(r.n), link: (r) => H(w, "/netmon/connections", { rip: r.ip }), empty: fwOff(d) ? "Firewall logs not connected" : "No blocks" }) : null,
    fw_ports: (b, d, w, x) => x.fw ? NM.rank(b, x.fw.top_ports.slice(0, lim(w)).map((r) => ({ ...r, in_b: +r.n, out_b: 0 })), { label: (r) => `${r.proto || ""}/${r.dport}`, value: (r) => `${fmtNum(r.n)} · ${fmtNum(r.sources)} src`, link: (r) => H(w, "/netmon/firewall"), empty: fwOff(d) ? "Firewall logs not connected" : "No blocks" }) : null,
    fw_lan: (b, d, w, x) => x.fw ? NM.rank(b, x.fw.lan_blocked.slice(0, lim(w)).map((r) => ({ ...r, in_b: 0, out_b: +r.n })), { label: (r) => r.name || r.ip, value: (r) => fmtNum(r.n), link: (r) => H(w, `/netmon/servers/${r.ip}`), empty: fwOff(d) ? "Firewall logs not connected" : "No internal host was blocked" }) : null,
    blocked_countries: (b, d, w, x) => { if (!x.countries) return; const B = x.countries.blocks || {};
      if (B.state === "unavailable") return NM.state(b, "empty", "Firewall logs not connected");
      if (B.state === "error") return NM.state(b, "error", B.error || "Blocked activity unavailable");
      const rows = Object.entries(B.countries || {}).map(([cc, v]) => ({ cc, in_b: v.in, out_b: v.out })).sort((a, c) => (c.in_b + c.out_b) - (a.in_b + a.out_b)).slice(0, lim(w));
      NM.rank(b, rows, { label: (r) => (x.countries.countries.find((c) => c.cc === r.cc) || {}).name || r.cc, value: (r) => `⬇ ${fmtNum(r.in_b)} ⬆ ${fmtNum(r.out_b)}`, link: (r) => H(w, `/netmon/countries/${r.cc}`), empty: "No logged blocks" }); },
    ids_sigs: (b, d, w, x) => x.ids ? NM.table(b, [{ label: "Sev", get: (r) => sev({ 1: "high", 2: "medium" }[r.severity] || "low") }, { label: "Signature", get: (r) => r.signature },
      { label: "Hits", cls: "num", get: (r) => fmtNum(r.hits) }], x.ids.signatures.slice(0, lim(w)), { empty: idsOff(d) ? "Suricata not connected" : "No IDS alerts" }) : null,
    ids_recent: (b, d, w, x) => x.ids ? NM.table(b, [{ label: "Time", get: (r) => fmtTime(r.ms / 1000) }, { label: "Sev", get: (r) => sev({ 1: "high", 2: "medium" }[r.severity] || "low") },
      { label: "Signature", get: (r) => r.signature }, { label: "Source", get: (r) => r.src_name || r.src }, { label: "Target", get: (r) => `${r.dst}:${r.dport || ""}` }],
      x.ids.recent.slice(0, lim(w)), { empty: idsOff(d) ? "Suricata not connected" : "No IDS alerts" }) : null,
  };

  function build() {
    node.replaceChildren(); maps = {}; built.length = 0; clocks = [];
    node.classList.toggle("dense", !!layout.dense);
    node.style.setProperty("--wbscale", (layout.scale || 100) / 100);
    layout.widgets.forEach((w, i) => {
      w._k = `${i}-${w.type}`;
      const cat = def.catalog[w.type] || { label: w.type };
      const kpiLike = isKpi(w), link = mode.edit ? null : H(w, LINK[w.type] || "/netmon/");
      const scopeTag = w.range || w.site ? el("span", { class: "tile-scope", text: [w.range, w.site && (def.sites.find((s) => s.id === w.site) || {}).name].filter(Boolean).join(" · ") }) : null;
      const title = w.title || cat.label;
      const head = kpiLike || mode.edit ? el("div", { class: "tile-h" }, title, scopeTag) : el("a", { class: "tile-h", href: link }, el("span", {}, title, scopeTag), el("span", { class: "go", text: "→" }));
      const body = el("div", { class: "tile-b" });
      const tile = el(kpiLike && !mode.edit && w.type !== "text" ? "a" : "div", { class: `tile t-${w.type} ${kpiLike ? "kpi-tile" : ""} ${kpiLike && !mode.edit ? "link" : ""} ${w.bare ? "bare" : ""}`,
        href: kpiLike && !mode.edit && w.type !== "text" ? link : null, style: `grid-column: span ${w.w}; grid-row: span ${w.h}`, "data-k": w._k, "data-i": i },
        w.bare && !kpiLike ? null : head, body);
      w._body = body; node.append(tile); built.push(tile);
      if (w.type === "clock") clocks.push(w);
    });
    if (!layout.widgets.length) node.append(el("div", { class: "state empty wbempty", text: mode.edit ? "Empty board — add tiles from the list on the left." : "This wallboard has no tiles yet." }));
    (mode.onBuild || (() => {}))(built);
  }

  // Size rows so the whole layout fits the visible height (kiosk, page, fullscreen or the editor's virtual screen);
  // the stacked phone layout scrolls. Rows holding only KPI tiles keep the height a KPI needs; the remaining height is
  // shared by the other rows.
  function fit() {
    if (!node) return;
    node.style.gridAutoRows = ""; node.style.gridTemplateRows = "";
    const preview = !!node.dataset.preview;
    if (!preview && window.matchMedia("(max-width: 1100px)").matches) return;
    const fs = document.fullscreenElement === node;
    const k = node.getBoundingClientRect().width / (node.offsetWidth || 1) || 1;   // editor preview is CSS-scaled
    const y0 = node.getBoundingClientRect().top;
    const top = preview || fs ? 0 : y0 + window.scrollY, pad = fs ? 32 : preview ? 0 : 18;
    const ps = preview ? getComputedStyle(node.parentElement) : null;
    const avail = (preview ? node.parentElement.clientHeight - parseFloat(ps.paddingTop) - parseFloat(ps.paddingBottom) : window.innerHeight) - top - pad;
    const KPI = Math.round(Math.max(96, Math.min(180, avail * 0.11)) * ((layout.scale || 100) / 100)), MIN = 48, PROBE = 100;
    const gap = parseFloat(getComputedStyle(node).rowGap) || 12;
    node.style.gridAutoRows = `${PROBE}px`;
    const rows = getComputedStyle(node).gridTemplateRows.split(" ").filter(Boolean).length || 1;
    const kpiOnly = Array(rows).fill(true);
    for (const t of node.children) {
      if (!t.classList.contains("tile")) continue;
      const r = t.getBoundingClientRect(), a = Math.round((r.top - y0) / k / (PROBE + gap)), n = Math.round((r.height / k + gap) / (PROBE + gap));
      if (!t.classList.contains("kpi-tile")) for (let j = a; j < a + n && j < rows; j++) kpiOnly[j] = false;
    }
    const nk = kpiOnly.filter(Boolean).length, nr = rows - nk;
    const free = avail - gap * (rows - 1) - nk * KPI;
    const h = nr ? Math.max(MIN, Math.floor(free / nr)) : KPI;
    const tpl = (hh) => kpiOnly.map((x) => `${x ? KPI : hh}px`).join(" ");
    node.style.gridTemplateRows = tpl(h);
    if (preview) return;
    // absorb page padding/margins we did not measure, so a layout that fits leaves no stray scrollbar
    const over = fs ? node.scrollHeight - node.clientHeight : document.documentElement.scrollHeight - window.innerHeight;
    if (over > 0 && nr && h > MIN) node.style.gridTemplateRows = tpl(Math.max(MIN, h - Math.ceil(over / nr)));
  }
  let fitT;
  const refit = () => { clearTimeout(fitT); fitT = setTimeout(() => { fit(); refresh(); }, 150); };
  window.addEventListener("resize", refit);
  document.addEventListener("fullscreenchange", refit);
  window.addEventListener("nm-theme", () => refresh());

  async function fetchOnce(url, maxAge) {
    const c = cache[url];
    if (c && Date.now() - c.t < maxAge) return c.p;
    const p = NM.get(url); cache[url] = { t: Date.now(), p };
    p.catch(() => { delete cache[url]; });
    return p;
  }
  async function refresh() {
    if (!layout) return;
    const maxAge = mode.edit ? 120000 : 1000;   // the editor re-renders on every change: reuse data for a while
    const groups = {};
    for (const w of layout.widgets) { const k = keyOf(w); (groups[k] = groups[k] || { w, ws: [], need: new Set() }).ws.push(w); const n = needsOf(w); if (n) groups[k].need.add(n); }
    let failed = null;
    await Promise.all(Object.values(groups).map(async (g) => {
      const qs = new URLSearchParams({ range: rangeOf(g.w) }); const s = siteOf(g.w); if (s && s !== "all") qs.set("site", s);
      const opt = (n, path) => g.need.has(n) ? fetchOnce(`${path}?${qs}`, maxAge).catch(() => null) : null;
      try {
        const [d, fw, ids, countries] = await Promise.all([fetchOnce(`/netmon/api/overview?${qs}`, maxAge),
          opt("fw", "/netmon/api/firewall"), opt("ids", "/netmon/api/ids"), opt("countries", "/netmon/api/countries")]);
        for (const w of g.ws) { if (!w._body || !w._body.isConnected) continue;
          try { R[w.type] && R[w.type](w._body, d, w, { fw, ids, countries }); } catch (e) { NM.state(w._body, "error", e.message); } }
      } catch (e) { failed = e; for (const w of g.ws) if (w._body) NM.state(w._body, "error", `Could not load data: ${e.message}`); }
    }));
    const info = document.getElementById("wbinfo");
    if (info) info.textContent = failed ? `update failed: ${failed.message}` : `${layout.range} · refresh ${layout.refresh} s · updated ${fmtTime(Date.now() / 1000)}`;
  }
  let clockT = null;
  function render(lay, m = {}) {
    layout = lay; mode = m; build(); fit(); refresh();
    clearInterval(timer); timer = mode.edit ? null : setInterval(() => { if (!document.hidden) refresh(); }, layout.refresh * 1000);
    clearInterval(clockT); clockT = clocks.length ? setInterval(() => clocks.forEach((w) => w._body && clockTick(w._body, w)), 1000) : null;
  }
  // kiosk rotation: hand over to the next board after its time (the next board's own setting continues the cycle)
  function rotation() {
    const nx = layout.next && def.boards.find((b) => b.id === layout.next);
    const lab = document.getElementById("wbnext");
    if (!nx || !node.dataset.kiosk) return;
    let left = layout.next_after;
    const t = () => { if (lab) lab.textContent = `next: ${nx.name} in ${left} s`; if (left-- <= 0) location.href = `/netmon/wallboards/${nx.id}?kiosk=1`; };
    t(); setInterval(() => { if (!document.hidden) t(); }, 1000);
  }
  async function init() {
    node = document.getElementById("wb"); if (!node) return;
    def = await NM.get(`/netmon/api/wallboards/${node.dataset.id}`);
    const force = node.dataset.themeForce;   // a board may be designed for one theme (a dark NOC wall)
    if (force === "light" || force === "dark") document.documentElement.dataset.theme = force;
    const sel = document.getElementById("wbsel");
    if (sel) { sel.replaceChildren(...def.boards.map((b) => el("option", { value: b.id, selected: b.id === def.id || null, text: b.name })));
      sel.addEventListener("change", () => {
        // Build the URL from an authorized board, never from a DOM string.
        const target = def.boards.find((b) => String(b.id) === sel.value);
        if (target && Number.isSafeInteger(target.id) && target.id > 0) {
          location.href = `/netmon/wallboards/${target.id}`;
        }
      });
    }
    const fs = document.getElementById("wbfull"); if (fs) fs.addEventListener("click", () => node.requestFullscreen && node.requestFullscreen());
    const ck = document.getElementById("wbclock"); if (ck) { const t = () => { ck.textContent = `${new Date().toLocaleString()} (${NM.tz})`; }; t(); setInterval(t, 1000); }
    if (!node.dataset.preview) { render(def.layout); rotation(); }
    return def;
  }
  const ready = new Promise((res) => document.addEventListener("DOMContentLoaded", () => init().then(res)));
  return { ready, render, fit, def: () => def, tiles: () => built };
})();
