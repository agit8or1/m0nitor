// Wall-sized world traffic flow map for wallboards: arcs from the site to every busy country (and regions of the site's
// own country), animated particles whose density follows volume, country labels, totals and top-countries panels, and
// firewall-blocked sources that stop at the site. Same conventions as the overview map: teal = inbound, purple =
// outbound, grey dotted = blocked, red ◆ only for open findings. Arcs are aggregated communication over the window, not
// routes or real-time paths; the footer says so.
"use strict";
const NMFlow = (() => {
  const { el, fmtBytes, fmtBps, fmtNum } = NM;
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  // the browser reports the operating system's "reduce motion" setting (Windows: Animation effects off; also many
  // remote-desktop sessions): particles and pulses stay off, and the footer says why instead of looking broken
  const MOTION_OFF = " · animation off: this device asks for reduced motion (Windows: Settings → Accessibility → Visual effects → Animation effects)";
  const WIN = { "15m": "the last 15 minutes", "1h": "the last hour", "6h": "the last 6 hours", "24h": "the last 24 hours", "7d": "the last 7 days" };

  function create(node, { onSelect } = {}) {
    node.classList.add("fm");
    const svgBox = el("div", { class: "fm-svg" }), canvas = el("canvas", { class: "fm-canvas", "aria-hidden": "true" });
    const stats = el("div", { class: "fm-panel fm-stats" }), leaders = el("div", { class: "fm-panel fm-leaders" });
    const legend = el("div", { class: "fm-panel fm-legend" }), foot = el("div", { class: "fm-foot" });
    // the totals and top-countries panels sit in a dock beside the map (wide tiles) or below it (tall tiles), and the
    // map is fitted into the remaining area, so no panel ever covers a country
    const dockBox = el("div", { class: "fm-dock" }, stats, leaders);
    const tip = el("div", { class: "tip", hidden: true, role: "tooltip" });
    node.replaceChildren(svgBox, canvas, dockBox, legend, foot, tip);
    let features = null, meta = null, proj = null, path = null, svg = null, gC, gA, gD, gL, gS, gM, W = 0, H = 0, last = null, opts = {};
    let MW = 0, MH = 0, dockKey = "";
    let arcs = [], parts = [], raf = 0, prevT = 0, colors = {};

    const ready = (async () => {
      meta = await NMMap.meta();
      const topo = await fetch("/netmon/static/countries-110m.json").then((r) => r.json());
      const numToA2 = {}; for (const [a2, m] of Object.entries(meta)) if (m.n) numToA2[String(+m.n)] = a2;
      features = topojson.feature(topo, topo.objects.countries).features.filter((f) => f.id !== "010");
      for (const f of features) f.properties.cc = numToA2[String(+f.id)] || "";
      build();
      let rt; new ResizeObserver(() => { clearTimeout(rt); rt = setTimeout(() => {
        if (Math.abs(node.clientWidth - W) > 2 || Math.abs(node.clientHeight - H) > 2) { build(); if (last) draw(); }
      }, 150); }).observe(node);
    })();
    const cname = (cc) => (meta && meta[cc] && meta[cc].name) || cc;

    function build() {
      W = Math.max(320, node.clientWidth || 1200); H = Math.max(200, node.clientHeight || W / 2);
      layout();
      proj = d3.geoNaturalEarth1().fitExtent([[8, 8], [MW - 8, MH - 8]], { type: "FeatureCollection", features });
      path = d3.geoPath(proj);
      svgBox.replaceChildren();
      svg = d3.select(svgBox).append("svg").attr("viewBox", `0 0 ${W} ${H}`).attr("role", "img")
        .attr("aria-label", "World map of traffic between this site and other countries");
      svg.append("rect").attr("class", "fm-sea").attr("width", W).attr("height", H);
      svg.append("path").datum(d3.geoGraticule10()).attr("class", "graticule").attr("d", path);
      gC = svg.append("g"); gA = svg.append("g"); gD = svg.append("g"); gL = svg.append("g"); gS = svg.append("g"); gM = svg.append("g");
      gC.selectAll("path").data(features).join("path").attr("class", "country fm-c").attr("d", path)
        .on("pointermove", (ev, f) => showTip(ev, countryTip(f.properties.cc))).on("pointerleave", hideTip)
        .on("click", (ev, f) => f.properties.cc && onSelect && onSelect(f.properties.cc));
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
      canvas.style.width = `${W}px`; canvas.style.height = `${H}px`;
      canvas.getContext("2d").setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    // Map area (MW x MH) and dock: a column on the right when the tile is wider than the map's own shape, otherwise a
    // band along the bottom; none when both panels are switched off.
    function layout() {
      const fs = Math.max(11, Math.min(20, W / 105));
      node.style.setProperty("--fm-fs", `${fs}px`);
      const want = opts.stats !== false || opts.leaders !== false;
      dockKey = String(want);
      let dock = "none"; MW = W; MH = H;
      if (want && W / H >= 1.7) {
        const col = Math.round(Math.max(fs * 15, Math.min(W * 0.2, fs * 19)));
        dock = "side"; MW = W - col; node.style.setProperty("--fm-col", `${col}px`);
      } else if (want) {
        const band = Math.round(Math.min(H * 0.36, fs * 10.5));
        dock = "bottom"; MH = H - band; node.style.setProperty("--fm-band", `${band}px`);
      }
      node.dataset.dock = dock;
      dockBox.hidden = dock === "none";
    }

    const vol = (c, dir) => dir === "in" ? c.in_b : dir === "out" ? c.out_b : c.in_b + c.out_b;
    // quadratic curve site <-> target, bent to the side of its direction so inbound and outbound never overlap
    function curve(p0, p1, dir, k = 1) {
      const d = Math.hypot(p1[0] - p0[0], p1[1] - p0[1]), sign = dir === "out" ? -1 : 1, bend = k * Math.min(0.24, 30 / d + 0.08);
      const c = [(p0[0] + p1[0]) / 2 - sign * (p1[1] - p0[1]) * bend, (p0[1] + p1[1]) / 2 + sign * (p1[0] - p0[0]) * bend - d * 0.12];
      return dir === "out" ? { a: p0, c, b: p1, len: d * 1.15 } : { a: p1, c, b: p0, len: d * 1.15 };
    }
    const at = (q, t) => { const u = 1 - t; return [u * u * q.a[0] + 2 * u * t * q.c[0] + t * t * q.b[0], u * u * q.a[1] + 2 * u * t * q.c[1] + t * t * q.b[1]]; };

    function countryTip(cc) {
      if (!last || !cc) return null;
      const c = last.byCc[cc], b = last.blk[cc], a = last.d.alert_countries[cc];
      const row = (k, v) => el("div", { class: "r" }, k, el("b", { text: v }));
      return [el("div", { class: "t", text: `${cname(cc)} · ${cc}` }),
        c ? row("Inbound", `${fmtBytes(c.in_b)} · avg ${fmtBps(c.in_b * 8 / last.span)}`) : row("Traffic", "none in this window"),
        c ? row("Outbound", `${fmtBytes(c.out_b)} · avg ${fmtBps(c.out_b * 8 / last.span)}`) : null,
        c ? row("Flows", fmtNum(c.flows)) : null, c && c.top_asname ? row("Top organization", c.top_asname) : null,
        b ? row("Firewall blocks", `${fmtNum(b.in)} in · ${fmtNum(b.out)} out (logged)`) : null,
        a && a.security ? row("Security", `${a.security} open finding${a.security > 1 ? "s" : ""} name endpoints here`) : null,
        el("div", { class: "muted small", text: "Click to open this country" })];
    }
    function showTip(ev, kids) {
      if (!kids) return hideTip();
      tip.replaceChildren(...kids.filter(Boolean)); tip.hidden = false;
      const [mx, my] = d3.pointer(ev, node);
      let left = mx + 16; if (left + tip.offsetWidth > W) left = mx - tip.offsetWidth - 16;
      tip.style.left = `${Math.max(0, left)}px`; tip.style.top = `${Math.max(0, Math.min(my - 10, H - tip.offsetHeight - 4))}px`;
    }
    function hideTip() { tip.hidden = true; }

    async function render(d, o = {}) {
      await ready;
      const byCc = Object.fromEntries(d.countries.map((c) => [c.cc, c]));
      const blk = (o.blocks && d.blocks && d.blocks.countries) || {};
      last = { d, byCc, blk, span: (d.scope && d.scope.span) || 900, blocksState: o.blocks ? (d.blocks ? d.blocks.state : "loading") : "off" };
      opts = { dir: "both", shade: "bytes", arcs: 24, particles: true, labels: true, regions: true, stats: true, leaders: true, legend: true, ...o };
      if (String(opts.stats !== false || opts.leaders !== false) !== dockKey) build();   // dock appears or goes away
      draw();
    }

    function draw() {
      const { d, byCc, blk } = last, st = opts;
      colors = { in: NM.css("--in"), out: NM.css("--out"), blk: NM.css("--ink-2"), ink: NM.css("--ink"), page: NM.css("--page") };
      const dark = (() => { const c = d3.color(colors.page); return c ? d3.hsl(c).l < 0.4 : false; })();
      // country shading (log ramp, same tokens as the overview map)
      const val = (c) => !c ? 0 : st.shade === "flows" ? c.flows : st.shade === "alerts" ? (((d.alert_countries[c.cc] || {}).security || 0) * 10 + ((d.alert_countries[c.cc] || {}).info || 0)) : vol(c, st.dir);
      const vals = d.countries.map(val).filter((v) => v > 0), lo = d3.min(vals) || 1, hi = Math.max(d3.max(vals) || 1, lo * 10);
      const ramp = st.shade === "alerts" ? ["--alert-lo", "--alert-hi"] : ["--shade-lo", "--shade-hi"];
      const color = d3.scaleSequentialLog(d3.interpolateLab(NM.css(ramp[0]), NM.css(ramp[1]))).domain([lo, hi]).clamp(true);
      gC.selectAll("path").attr("fill", (f) => { const v = val(byCc[f.properties.cc]); return v > 0 ? color(v) : "var(--map-empty)"; });

      const sites = d.sites || [], home = sites[0];
      const homeCc = home ? (home.cc || (features.find((f) => f.properties.cc && d3.geoContains(f, [home.lon, home.lat])) || { properties: {} }).properties.cc) : null;
      const p0 = home ? proj([home.lon, home.lat]) : null;
      const near = (p) => Math.hypot(p[0] - p0[0], p[1] - p0[1]) < Math.max(14, W / 90);
      // targets: country centroids (minus what regions place), plus the site's own country by region
      const regs = st.regions && d.home && d.home.cc === homeCc ? (d.home.regions || []).filter((x) => x.ll) : [];
      const placed = { in_b: d3.sum(regs, (x) => x.in_b), out_b: d3.sum(regs, (x) => x.out_b) };
      const tg = [];
      if (p0) {
        for (const c0 of d.countries) {
          if (!c0.ll || c0.cc === "??") continue;
          const c = c0.cc === homeCc ? { ...c0, in_b: Math.max(0, c0.in_b - placed.in_b), out_b: Math.max(0, c0.out_b - placed.out_b) } : c0;
          const p1 = proj([c.ll[1], c.ll[0]]); if (!p1 || near(p1) || vol(c, st.dir) <= 0) continue;
          tg.push({ key: c.cc, label: c.name || cname(c.cc), cc: c.cc, c, p1, v: vol(c, st.dir) });
        }
        for (const x of regs) { const p1 = proj([x.ll[1], x.ll[0]]); if (!p1 || near(p1) || vol(x, st.dir) <= 0) continue;
          tg.push({ key: `r:${x.key || x.region}`, label: x.region || x.city, cc: x.cc, c: x, p1, v: vol(x, st.dir), region: true }); }
      }
      tg.sort((a, b) => b.v - a.v);
      const shown = tg.slice(0, st.arcs);
      const maxV = d3.max(shown, (t) => Math.max(t.c.in_b, t.c.out_b)) || 1;
      const wS = d3.scaleSqrt().domain([0, maxV]).range([0.6, Math.max(3, W / 260)]);
      arcs = [];
      for (const t of shown) for (const dir of st.dir === "both" ? ["in", "out"] : [st.dir]) {
        const b = dir === "in" ? t.c.in_b : t.c.out_b; if (b <= 0) continue;
        arcs.push({ key: t.key + dir, dir, t, b, w: wS(b), q: curve(p0, t.p1, dir), n: b / maxV });
      }
      // firewall-blocked inbound sources (logged block events by source country): they stop at the site's shield
      const bl = p0 ? Object.entries(blk).filter(([cc, x]) => x.in > 0 && cc !== homeCc)
        .map(([cc, x]) => { const ll = (byCc[cc] && byCc[cc].ll) || (meta[cc] && meta[cc].ll); const p1 = ll && proj([ll[1], ll[0]]);
          return p1 && !near(p1) ? { cc, n: x.in, p1 } : null; }).filter(Boolean).sort((a, b) => b.n - a.n).slice(0, 14) : [];
      const maxB = d3.max(bl, (x) => x.n) || 1;
      for (const x of bl) arcs.push({ key: `b:${x.cc}`, dir: "blk", t: { cc: x.cc, label: cname(x.cc), p1: x.p1 }, b: x.n, w: 1.1, q: curve(p0, x.p1, "in", 1.8), n: Math.log1p(x.n) / Math.log1p(maxB) * 0.6 });

      const sel = gA.selectAll("path").data(arcs, (a) => a.key).join("path")
        .attr("class", (a) => `fm-arc ${a.dir}`).attr("d", (a) => `M${a.q.a[0]},${a.q.a[1]} Q${a.q.c[0]},${a.q.c[1]} ${a.q.b[0]},${a.q.b[1]}`)
        .attr("stroke-width", (a) => a.w);
      sel.on("pointermove", (ev, a) => showTip(ev, countryTip(a.t.cc))).on("pointerleave", hideTip)
        .on("click", (ev, a) => a.t.cc && onSelect && onSelect(a.t.cc));
      // endpoint dots, sized by volume, with a slow pulse on the busiest
      const ends = shown.map((t) => ({ ...t, r: 2 + 6 * Math.sqrt(t.v / (shown[0] ? shown[0].v : 1)) }));
      gD.selectAll("g").data(ends, (t) => t.key).join((en) => { const g = en.append("g"); g.append("circle").attr("class", "fm-pulse"); g.append("circle").attr("class", "fm-dot"); return g; })
        .attr("transform", (t) => `translate(${t.p1[0]},${t.p1[1]})`)
        .call((g) => { g.select(".fm-dot").attr("r", (t) => t.r * W / 1600 + 1.5); g.select(".fm-pulse").attr("r", (t) => t.r * W / 1600 + 1.5).style("animation-delay", (t, i) => `${(i % 7) * 0.4}s`)
          .attr("display", (t, i) => reduce || i >= 12 ? "none" : null); })
        .on("pointermove", (ev, t) => showTip(ev, countryTip(t.cc))).on("pointerleave", hideTip)
        .on("click", (ev, t) => t.cc && onSelect && onSelect(t.cc));

      // labels for the busiest targets, skipping any that would overlap one already placed
      gL.selectAll("*").remove();
      if (st.labels) {
        const boxes = p0 ? [[p0[0] - 4, p0[1] - 30, p0[0] + 160, p0[1] + 30]] : [];
        const fs = parseFloat(node.style.getPropertyValue("--fm-fs")) || 13;
        for (const t of shown.slice(0, 14)) {
          const txt = `${t.label} ${fmtBytes(t.v)}`, w = txt.length * fs * 0.55, x = t.p1[0] + 8, y = t.p1[1] - 6;
          const bx = [x - 2, y - fs, x + w, y + 4];
          if (bx[2] > MW || bx[3] > MH || boxes.some((o) => !(bx[2] < o[0] || bx[0] > o[2] || bx[3] < o[1] || bx[1] > o[3]))) continue;
          boxes.push(bx);
          const g = gL.append("text").attr("class", "fm-label").attr("x", x).attr("y", y);
          g.append("tspan").text(t.label); g.append("tspan").attr("class", "v").attr("dx", fs * 0.35).text(fmtBytes(t.v));
        }
      }
      // sites: the home site gets a halo; a shield ring when blocked sources are drawn
      gS.selectAll("*").remove();
      for (const s of sites) { const p = proj([s.lon, s.lat]); if (!p) continue;
        if (s === home) { gS.append("circle").attr("class", "fm-halo").attr("cx", p[0]).attr("cy", p[1]).attr("r", Math.max(10, W / 110));
          if (bl.length) gS.append("circle").attr("class", "fm-shield").attr("cx", p[0]).attr("cy", p[1]).attr("r", Math.max(16, W / 70)); }
        gS.append("circle").attr("class", "site").attr("cx", p[0]).attr("cy", p[1]).attr("r", Math.max(4, W / 300));
        gS.append("text").attr("class", "fm-site-t").attr("x", p[0] + Math.max(10, W / 140)).attr("y", p[1] + 4).text(s.name); }
      // red ◆ = countries whose endpoints are named in open findings (never a red arc)
      const marks = Object.entries(d.alert_countries || {}).filter(([, a]) => a.security > 0).map(([cc]) => {
        const c = byCc[cc], ll = (c && c.ll) || (meta[cc] && meta[cc].ll); const p = cc === homeCc && p0 ? [p0[0] + 22, p0[1] - 20] : ll && proj([ll[1], ll[0]]);
        return p ? { cc, p } : null; }).filter(Boolean);
      const ms = Math.max(60, W / 10);
      gM.selectAll("path").data(marks, (m) => m.cc).join("path").attr("class", "amark").attr("d", d3.symbol(d3.symbolDiamond, ms)())
        .attr("transform", (m) => `translate(${m.p[0]},${m.p[1]})`)
        .on("pointermove", (ev, m) => showTip(ev, countryTip(m.cc))).on("pointerleave", hideTip)
        .on("click", (ev, m) => onSelect && onSelect(m.cc));

      panels(shown, bl, homeCc);
      seed(dark);
    }

    function panels(shown, bl, homeCc) {
      const { d } = last, st = opts, S = d.summary || {};
      const c = (d.counters || []).find((x) => x.ok && x.current && Date.now() / 1000 - x.current.t < 60);
      const big = (cls, k, v, s) => el("div", { class: `fm-kv ${cls}` }, el("div", { class: "k", text: k }), el("div", { class: "v", text: v }), s ? el("div", { class: "s", text: s }) : null);
      const pk = (dir) => { const v = c ? c[`peak_${dir}_bps`] : (d.flow_series || {})[`peak_${dir}_bps`]; return v != null ? ` · max ${fmtBps(v)}` : ""; };
      stats.hidden = !st.stats; leaders.hidden = !st.leaders; legend.hidden = !st.legend;
      if (st.stats) stats.replaceChildren(
        big("in", "⬇ Inbound", fmtBps(c ? c.current.in_bps : S.in_avg_bps), `${c ? "now" : "window average"}${pk("in")}`),
        big("out", "⬆ Outbound", fmtBps(c ? c.current.out_bps : S.out_avg_bps), `${c ? "now" : "window average"}${pk("out")}`),
        el("div", { class: "fm-row" }, big("", "Countries", fmtNum(S.countries)), big("", "Remote addresses", fmtNum(S.peers)),
          last.blocksState === "ok" || bl.length ? big("blk", "⛔ Blocked", fmtNum(d3.sum(Object.values(last.blk), (x) => x.in))) : null));
      const bk = stats.querySelector(".fm-kv.blk"); if (bk) bk.title = "Logged inbound block events (firewall log) in this window";
      if (st.leaders) {
        const list = d.countries.filter((x) => x.cc !== "??").slice(0, 6), mx = d3.max(list, (x) => x.in_b + x.out_b) || 1;
        leaders.replaceChildren(el("div", { class: "fm-h", text: "Top countries" }), ...list.map((x) => {
          const a = el("a", { class: "fm-lead", href: "#" }, el("span", { class: "cc", text: x.cc }), el("span", { class: "n", text: x.name || cname(x.cc) }),
            el("span", { class: "b", text: fmtBytes(x.in_b + x.out_b) }),
            el("span", { class: "bar" }, el("i", { class: "i", style: `width:${(100 * x.in_b / mx).toFixed(1)}%` }), el("i", { class: "o", style: `width:${(100 * x.out_b / mx).toFixed(1)}%` })));
          a.addEventListener("click", (ev) => { ev.preventDefault(); onSelect && onSelect(x.cc); });
          if (x.cc === homeCc) a.classList.add("home");
          return a; }));
      }
      if (st.legend) {
        const it = (sw, t) => el("span", { class: "item" }, sw, t);
        legend.replaceChildren(
          st.dir !== "out" ? it(el("span", { class: "arcsw in" }), "Inbound") : null, st.dir !== "in" ? it(el("span", { class: "arcsw out" }), "Outbound") : null,
          bl.length ? it(el("span", { class: "arcsw blk" }), "Blocked by firewall") : null,
          it(el("span", { class: "lgdot site" }), "Site"), it(el("span", { class: "lgdiamond" }), "Security finding"),
          el("span", { class: "item muted", text: "Line width & particles = volume" }));
      }
      const blkNote = last.blocksState === "unavailable" ? " · blocked sources: firewall logs not connected" : last.blocksState === "error" ? " · blocked sources unavailable" : "";
      foot.textContent = `${shown.length} of ${d.countries.filter((x) => x.cc !== "??").length} places drawn · aggregated over ${WIN[d.scope && d.scope.range] || "the selected window"} — communication, not routes or real-time paths · country-level GeoIP${blkNote}${reduce && opts.particles ? MOTION_OFF : ""}`;
    }

    // ---- particles (canvas) ------------------------------------------------------------------------------------
    function seed(dark) {
      cancelAnimationFrame(raf); parts = [];
      const ctx = canvas.getContext("2d"); ctx.clearRect(0, 0, W, H);
      if (reduce || !opts.particles) return;
      colors.glow = dark;
      for (const a of arcs) {
        // 1..9 particles per arc by log share of volume; constant pixel speed so long arcs are not faster
        const n = Math.max(1, Math.round(1 + 8 * (a.dir === "blk" ? a.n : Math.pow(a.n, 0.45))));
        for (let i = 0; i < n; i++) parts.push({ a, t: i / n + Math.random() / n, sp: (0.9 + Math.random() * 0.3) });
      }
      prevT = performance.now();
      const tick = (now) => {
        if (!node.isConnected) return;
        raf = requestAnimationFrame(tick);
        if (document.hidden) { prevT = now; return; }
        const dt = Math.min(0.1, (now - prevT) / 1000); prevT = now;
        frame(dt);
      };
      raf = requestAnimationFrame(tick);
    }
    function frame(dt) {
      const ctx = canvas.getContext("2d"), px = Math.max(1.2, W / 900), speed = Math.max(60, W / 14);   // px per second
      ctx.clearRect(0, 0, W, H);
      ctx.globalCompositeOperation = colors.glow ? "lighter" : "source-over";
      for (const p of parts) {
        const a = p.a, stop = a.dir === "blk" ? 0.9 : 1;
        p.t += dt * p.sp * speed / Math.max(40, a.q.len);
        if (p.t > stop) p.t -= stop;
        const col = a.dir === "in" ? colors.in : a.dir === "out" ? colors.out : colors.blk;
        // a short fading tail behind the head
        for (let k = 4; k >= 0; k--) {
          const t = p.t - k * 0.012; if (t < 0) continue;
          const [x, y] = at(a.q, t);
          ctx.globalAlpha = (1 - k / 5) * (a.dir === "blk" ? 0.7 : 0.9);
          ctx.fillStyle = col; ctx.beginPath(); ctx.arc(x, y, px * (k ? 0.8 : 1.4) * (0.8 + a.w / 6), 0, 6.283); ctx.fill();
        }
        if (a.dir === "blk" && p.t > stop - 0.04) {   // the blocked particle flashes as it hits the shield
          const [x, y] = at(a.q, p.t); ctx.globalAlpha = 0.5; ctx.strokeStyle = col; ctx.lineWidth = 1;
          ctx.beginPath(); ctx.arc(x, y, px * 4, 0, 6.283); ctx.stroke();
        }
      }
      ctx.globalAlpha = 1; ctx.globalCompositeOperation = "source-over";
    }
    return { render, destroy: () => cancelAnimationFrame(raf) };
  }
  return { create };
})();
