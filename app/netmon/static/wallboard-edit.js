// Wallboard editor: tile palette (click or drag to add), a live board on a virtual screen of the chosen shape (drag a
// tile to move it, drag its corner to resize), and an inspector for the selected tile or the board. Undo/redo, keyboard
// moves, export. The board is rendered by WB (wallboard.js) with the editor's decorations.
"use strict";
(() => {
  const { el, $ } = NM;
  const SCREENS = { "16/9": [1920, 1080], "21/9": [2560, 1080], "16/10": [1920, 1200], "4/3": [1600, 1200], "9/16": [1080, 1920] };
  let def = null, lay = null, sel = -1, tab = "board", dirty = false;
  const hist = [], fut = [];
  const clone = (x) => JSON.parse(JSON.stringify(x));
  const strip = (l) => ({ ...l, widgets: l.widgets.map(({ _k, _body, ...w }) => w) });

  // ---- history --------------------------------------------------------------------------------------------------
  function commit(fn, { keepSel = true } = {}) {
    hist.push(JSON.stringify({ lay: strip(lay), sel })); if (hist.length > 100) hist.shift(); fut.length = 0;
    fn(); if (!keepSel) sel = -1; setDirty(true); redraw();
  }
  function undo(back = true) {
    const from = back ? hist : fut, to = back ? fut : hist; if (!from.length) return;
    to.push(JSON.stringify({ lay: strip(lay), sel })); const s = JSON.parse(from.pop()); lay = s.lay; sel = s.sel; setDirty(true); redraw();
  }
  function setDirty(v) { dirty = v; $("wbmsg").textContent = v ? "Unsaved changes" : ""; $("wbundo").disabled = !hist.length; $("wbredo").disabled = !fut.length; }

  // ---- virtual screen -------------------------------------------------------------------------------------------
  function screen() {
    const [vw, vh] = SCREENS[lay.aspect] || SCREENS["16/9"], frame = $("wbframe"), virt = $("wbvirt");
    // the whole virtual screen fits the stage's width and the window's height (portrait screens are tall)
    const k = Math.min(frame.parentElement.clientWidth / vw, Math.max(320, window.innerHeight - 120) / vh);
    virt.style.width = `${vw}px`; virt.style.height = `${vh}px`; virt.style.transform = `scale(${k})`;
    frame.style.width = `${Math.floor(vw * k)}px`; frame.style.height = `${Math.floor(vh * k)}px`;
    $("wbvname").textContent = $("wbname").value || def.name;
    document.querySelectorAll("#wbaspect button").forEach((b) => b.classList.toggle("on", b.dataset.v === (lay.aspect || "16/9")));
    let pref = "auto"; try { pref = localStorage.getItem("nm.theme") || "auto"; } catch (_) { /* private mode */ }
    const m = lay.theme && lay.theme !== "auto" ? lay.theme : pref, root = document.documentElement, was = root.dataset.theme || "";
    if (m === "light" || m === "dark") root.dataset.theme = m; else delete root.dataset.theme;
    if ((root.dataset.theme || "") !== was) window.dispatchEvent(new Event("nm-theme"));
  }
  let rdT;
  function redraw() {
    screen();
    WB.render(clone(lay), { edit: true, onBuild: decorate });
    inspector(); clearTimeout(rdT);
  }
  const scaleK = () => { const v = $("wbvirt"); return v.getBoundingClientRect().width / v.offsetWidth || 1; };

  // ---- tiles on the board: select, move, resize ---------------------------------------------------------------
  function decorate(tiles) {
    tiles.forEach((tile) => {
      const i = +tile.dataset.i, w = lay.widgets[i];
      tile.classList.toggle("sel", i === sel); tile.tabIndex = 0;
      tile.setAttribute("aria-label", `${w.title || def.catalog[w.type].label}, ${w.w} wide, ${w.h} high`);
      const handle = el("div", { class: "rs", title: "Drag to resize" }), badge = el("div", { class: "rsb", text: `${w.w}×${w.h}` });
      const ov = el("div", { class: "tile-ov" }, badge, handle);
      tile.append(ov);
      tile.addEventListener("focus", () => { if (sel !== i) { sel = i; tab = "tile"; markSel(); inspector(); } });
      ov.addEventListener("pointerdown", (ev) => ev.target === handle ? resize(ev, tile, i, badge) : move(ev, tile, i));
    });
  }
  function markSel() { WB.tiles().forEach((t) => t.classList.toggle("sel", +t.dataset.i === sel)); }
  function targetAt(x, y, self) {
    const t = document.elementsFromPoint(x, y).find((n) => n.classList && n.classList.contains("tile") && n !== self && n.closest("#wb"));
    if (!t) return null;
    const r = t.getBoundingClientRect();
    return { t, i: +t.dataset.i, after: x > r.left + r.width / 2 };
  }
  const clearDrop = () => document.querySelectorAll("#wb .drop-before, #wb .drop-after").forEach((n) => n.classList.remove("drop-before", "drop-after"));
  function move(ev, tile, i) {
    ev.preventDefault(); tile.focus({ preventScroll: true });
    const x0 = ev.clientX, y0 = ev.clientY; let drag = false, tgt = null;
    const mv = (e) => {
      if (!drag && Math.hypot(e.clientX - x0, e.clientY - y0) < 6) return;
      drag = true; tile.classList.add("dragging"); clearDrop();
      tgt = targetAt(e.clientX, e.clientY, tile);
      if (tgt) tgt.t.classList.add(tgt.after ? "drop-after" : "drop-before");
    };
    const up = () => {
      window.removeEventListener("pointermove", mv); window.removeEventListener("pointerup", up);
      tile.classList.remove("dragging"); clearDrop();
      if (drag && tgt) {
        let j = tgt.i + (tgt.after ? 1 : 0); if (j > i) j--;
        if (j !== i) commit(() => { const [w] = lay.widgets.splice(i, 1); lay.widgets.splice(j, 0, w); sel = j; });
      } else if (!drag) { sel = i; tab = "tile"; markSel(); inspector(); }
    };
    window.addEventListener("pointermove", mv); window.addEventListener("pointerup", up);
  }
  function resize(ev, tile, i, badge) {
    ev.preventDefault(); ev.stopPropagation();
    const w = lay.widgets[i], k = scaleK(), node = $("wb"), gap = (parseFloat(getComputedStyle(node).columnGap) || 12) * k;
    const r = tile.getBoundingClientRect(), nr = node.getBoundingClientRect();
    const col = (nr.width + gap) / 12, row = (r.height + gap) / w.h, x0 = ev.clientX, y0 = ev.clientY;
    let nw = w.w, nh = w.h;
    const mv = (e) => {
      nw = Math.max(1, Math.min(12, Math.round((r.width + gap + e.clientX - x0) / col)));
      nh = Math.max(1, Math.min(def.max.h, Math.round((r.height + gap + e.clientY - y0) / row)));
      tile.style.gridColumn = `span ${nw}`; tile.style.gridRow = `span ${nh}`; badge.textContent = `${nw}×${nh}`; tile.classList.add("resizing");
    };
    const up = () => {
      window.removeEventListener("pointermove", mv); window.removeEventListener("pointerup", up); tile.classList.remove("resizing");
      sel = i; tab = "tile";
      if (nw !== w.w || nh !== w.h) commit(() => { w.w = nw; w.h = nh; }); else { markSel(); inspector(); }
    };
    window.addEventListener("pointermove", mv); window.addEventListener("pointerup", up);
  }

  // ---- palette ----------------------------------------------------------------------------------------------------
  function newTile(t) { const c = def.catalog[t]; return { type: t, w: c.w, h: c.h, title: "", range: "", site: "", bare: false, opts: {} }; }
  function add(t, at) {
    if (lay.widgets.length >= def.max.tiles) { $("wbmsg").textContent = `A board holds at most ${def.max.tiles} tiles.`; return; }
    commit(() => { const j = at == null ? (sel >= 0 ? sel + 1 : lay.widgets.length) : at; lay.widgets.splice(j, 0, newTile(t)); sel = j; tab = "tile"; });
  }
  function dup(i) {
    if (lay.widgets.length >= def.max.tiles) { $("wbmsg").textContent = `A board holds at most ${def.max.tiles} tiles.`; return; }
    commit(() => { lay.widgets.splice(i + 1, 0, clone(strip({ widgets: [lay.widgets[i]] }).widgets[0])); sel = i + 1; tab = "tile"; });
  }
  function palette() {
    const q = $("wbsearch").value.trim().toLowerCase(), box = $("wbpal"); box.replaceChildren();
    for (const cat of def.categories) {
      const items = Object.entries(def.catalog).filter(([k, v]) => v.cat === cat && (!q || `${v.label} ${v.desc} ${k}`.toLowerCase().includes(q)));
      if (!items.length) continue;
      box.append(el("h3", { class: "grp", text: cat }));
      for (const [k, v] of items) {
        const b = el("button", { class: `palitem c-${cat.toLowerCase()}`, draggable: "true", title: v.desc, type: "button" },
          el("b", { text: v.label }), el("span", { class: "muted small", text: v.desc }));
        b.addEventListener("click", () => add(k));
        b.addEventListener("dragstart", (e) => { e.dataTransfer.setData("text/x-wbtile", k); e.dataTransfer.effectAllowed = "copy"; });
        box.append(b);
      }
    }
    if (!box.children.length) box.append(el("p", { class: "muted small", text: "No tile matches." }));
  }
  function dropZone() {
    const area = $("wbframe");
    area.addEventListener("dragover", (e) => { if (![...e.dataTransfer.types].includes("text/x-wbtile")) return; e.preventDefault(); clearDrop();
      const t = targetAt(e.clientX, e.clientY, null); if (t) t.t.classList.add(t.after ? "drop-after" : "drop-before"); });
    area.addEventListener("dragleave", (e) => { if (!area.contains(e.relatedTarget)) clearDrop(); });
    area.addEventListener("drop", (e) => { const k = e.dataTransfer.getData("text/x-wbtile"); if (!k) return; e.preventDefault(); clearDrop();
      const t = targetAt(e.clientX, e.clientY, null); add(k, t ? t.i + (t.after ? 1 : 0) : lay.widgets.length); });
  }

  // ---- inspector --------------------------------------------------------------------------------------------------
  const field = (label, input, hint) => el("label", { class: "fld" }, el("span", { text: label }), input, hint ? el("span", { class: "muted small", text: hint }) : null);
  const sel_ = (vals, cur, on) => { const s = el("select", {}, vals.map(([v, t]) => el("option", { value: v, selected: String(v) === String(cur) || null, text: t })));
    s.addEventListener("change", () => on(s.value)); return s; };
  const num = (v, lo, hi, on, step = 1) => { const n = el("input", { type: "number", min: lo, max: hi, step, value: v });
    n.addEventListener("change", () => { const x = Math.max(lo, Math.min(hi, Math.round(+n.value || lo))); n.value = x; on(x); }); return n; };
  const chk = (v, label, on) => { const c = el("input", { type: "checkbox", checked: v || null }); c.addEventListener("change", () => on(c.checked));
    return el("label", { class: "chk" }, c, ` ${label}`); };
  const txt = (v, max, on, area) => { const t = el(area ? "textarea" : "input", { maxlength: max, rows: area ? 4 : null, value: area ? null : v });
    if (area) t.value = v; t.addEventListener("change", () => on(t.value)); return t; };
  const set = (fn) => commit(fn);

  function inspector() {
    const box = $("wbinsp"), w = sel >= 0 ? lay.widgets[sel] : null;
    if (!w) tab = "board";
    const tb = (v, t) => { const b = el("button", { class: tab === v ? "on" : null, text: t, disabled: v === "tile" && !w || null }); b.addEventListener("click", () => { tab = v; inspector(); }); return b; };
    const kids = [el("div", { class: "seg wbe-tabs" }, tb("tile", "Tile"), tb("board", "Board"))];
    if (tab === "tile" && w) kids.push(...tileForm(w)); else kids.push(...boardForm());
    box.replaceChildren(...kids.flat().filter((x) => x != null && x !== false));
  }
  function tileForm(w) {
    const c = def.catalog[w.type], i = sel;
    const ranges = [["", `Board's (${lay.range})`], ...def.ranges.map((r) => [r, r])];
    const sites = [["", "Board's"], ...def.sites.map((s) => [s.id, s.name])];
    const btn = (t, f, cls) => { const b = el("button", { type: "button", class: cls || null, text: t }); b.addEventListener("click", f); return b; };
    return [
      el("h2", { text: c.label }), el("p", { class: "muted small", text: c.desc }),
      field("Title", txt(w.title, 60, (v) => set(() => { w.title = v; })), `blank = “${c.label}”`),
      el("div", { class: "fld2" }, field("Width (of 12)", num(w.w, 1, 12, (v) => set(() => { w.w = v; }))), field("Height (rows)", num(w.h, 1, def.max.h, (v) => set(() => { w.h = v; })))),
      el("div", { class: "fld2" }, field("Time range", sel_(ranges, w.range, (v) => set(() => { w.range = v; }))),
        def.sites.length > 1 ? field("Firewall", sel_(sites, w.site, (v) => set(() => { w.site = v; }))) : null),
      chk(!w.bare, "Frame and title", (v) => set(() => { w.bare = !v; })),
      ...(c.opts.length ? [el("h3", { class: "grp", text: "Options" }), ...c.opts.map((o) => optField(w, o))] : []),
      el("div", { class: "row wbe-acts" },
        btn("Duplicate", () => dup(i)),
        btn("◀ Earlier", () => i > 0 && set(() => { [lay.widgets[i - 1], lay.widgets[i]] = [lay.widgets[i], lay.widgets[i - 1]]; sel = i - 1; })),
        btn("Later ▶", () => i < lay.widgets.length - 1 && set(() => { [lay.widgets[i + 1], lay.widgets[i]] = [lay.widgets[i], lay.widgets[i + 1]]; sel = i + 1; })),
        btn("Remove", () => commit(() => { lay.widgets.splice(i, 1); sel = Math.min(i, lay.widgets.length - 1); }), "danger")),
    ];
  }
  function optField(w, o) {
    w.opts = w.opts || {};
    const cur = w.opts[o.k] !== undefined ? w.opts[o.k] : o.default, put = (v) => set(() => { w.opts[o.k] = v; });
    if (o.kind === "bool") return chk(cur, o.label, put);
    if (o.kind === "select") return field(o.label, sel_(o.choices, cur, put));
    if (o.kind === "int") return field(o.label, num(cur, o.lo, o.hi, put), `${o.lo}–${o.hi}`);
    return field(o.label, txt(cur, o.max, put, o.kind === "textarea"));
  }
  function boardForm() {
    const others = def.boards.filter((b) => b.id !== def.id);
    const scale = el("input", { type: "range", min: 70, max: 200, step: 5, value: lay.scale || 100 }), sv = el("b", { text: `${lay.scale || 100} %` });
    scale.addEventListener("input", () => { sv.textContent = `${scale.value} %`; });
    scale.addEventListener("change", () => set(() => { lay.scale = +scale.value; }));
    return [
      el("h2", { text: "Board" }),
      el("div", { class: "fld2" }, field("Time range", sel_(def.ranges.map((r) => [r, r]), lay.range, (v) => set(() => { lay.range = v; }))),
        field("Refresh (seconds)", num(lay.refresh, 10, 600, (v) => set(() => { lay.refresh = v; })))),
      def.sites.length > 1 ? field("Firewall", sel_([["all", "All firewalls"], ...def.sites.map((s) => [s.id, s.name])], lay.site || "all", (v) => set(() => { lay.site = v; })),
        "Tiles can override this and the time range one by one.") : null,
      field("Theme", sel_([["auto", "Viewer's choice"], ["dark", "Always dark"], ["light", "Always light"]], lay.theme || "auto", (v) => set(() => { lay.theme = v; }))),
      field("Text size", el("div", { class: "row" }, scale, sv), "Larger text for screens seen from across the room"),
      chk(lay.dense, "Fill gaps (later small tiles move up into empty space)", (v) => set(() => { lay.dense = v; })),
      el("h3", { class: "grp", text: "Rotation (kiosk mode)" }),
      field("Then show", sel_([[0, "— stay on this board —"], ...others.map((b) => [b.id, b.name])], lay.next || 0, (v) => set(() => { lay.next = +v; })),
        "Point several boards at each other to cycle them on one screen."),
      lay.next ? field("After (seconds)", num(lay.next_after || 60, 10, 3600, (v) => set(() => { lay.next_after = v; }))) : null,
      el("h3", { class: "grp", text: "Tiles" }),
      el("p", { class: "muted small", text: `${lay.widgets.length} of ${def.max.tiles} tiles. Select a tile on the board to change it.` }),
      lay.widgets.length ? (() => { const b = el("button", { type: "button", class: "danger", text: "Remove all tiles" });
        b.addEventListener("click", () => confirm("Remove every tile from this board?") && commit(() => { lay.widgets = []; }, { keepSel: false })); return b; })() : null,
    ];
  }

  // ---- keyboard, save, boot ----------------------------------------------------------------------------------------
  function keys(e) {
    const inField = e.target.closest && e.target.closest("input, textarea, select");
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === "z" && !inField) { e.preventDefault(); undo(!e.shiftKey); return; }
    if (mod && e.key.toLowerCase() === "y" && !inField) { e.preventDefault(); undo(false); return; }
    if (mod && e.key.toLowerCase() === "s") { e.preventDefault(); save(); return; }
    if (inField || sel < 0) return;
    const w = lay.widgets[sel], i = sel;
    if (e.key === "Escape") { sel = -1; markSel(); inspector(); return; }
    if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); commit(() => { lay.widgets.splice(i, 1); sel = Math.min(i, lay.widgets.length - 1); }); refocus(); return; }
    if (mod && e.key.toLowerCase() === "d") { e.preventDefault(); dup(i); refocus(); return; }
    const d = { ArrowLeft: -1, ArrowUp: -1, ArrowRight: 1, ArrowDown: 1 }[e.key]; if (!d) return;
    e.preventDefault();
    if (e.shiftKey) {
      const horiz = e.key === "ArrowLeft" || e.key === "ArrowRight";
      commit(() => { if (horiz) w.w = Math.max(1, Math.min(12, w.w + d)); else w.h = Math.max(1, Math.min(def.max.h, w.h + d)); });
    } else { const j = i + d; if (j < 0 || j >= lay.widgets.length) return;
      commit(() => { [lay.widgets[i], lay.widgets[j]] = [lay.widgets[j], lay.widgets[i]]; sel = j; }); }
    refocus();
  }
  const refocus = () => { const t = WB.tiles()[sel]; if (t) t.focus({ preventScroll: true }); };
  async function save() {
    $("wbmsg").textContent = "Saving…";
    const r = await fetch(`/netmon/api/wallboards/${def.id}`, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF": $("csrf").value }, body: JSON.stringify({ name: $("wbname").value, layout: strip(lay) }) });
    if (!r.ok) { $("wbmsg").textContent = `Save failed (HTTP ${r.status})`; return; }
    const j = await r.json(); lay = { ...j.layout, aspect: lay.aspect }; setDirty(false); $("wbmsg").textContent = `Saved ${NM.fmtTime(Date.now() / 1000)}`; redraw();
  }

  WB.ready.then((d) => {
    def = d; lay = clone(d.layout); lay.aspect = lay.aspect || "16/9";
    $("wbname").value = d.name;
    $("wbname").addEventListener("input", () => { setDirty(true); $("wbvname").textContent = $("wbname").value; });
    $("wbsearch").addEventListener("input", palette);
    $("wbundo").addEventListener("click", () => undo(true)); $("wbredo").addEventListener("click", () => undo(false));
    $("wbsave").addEventListener("click", save);
    $("wbaspect").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) commit(() => { lay.aspect = b.dataset.v; }); });
    document.addEventListener("keydown", keys);
    window.addEventListener("beforeunload", (e) => { if (dirty) { e.preventDefault(); e.returnValue = ""; } });
    $("wbcancel").addEventListener("click", (e) => { if (dirty && !confirm("Leave without saving your changes?")) e.preventDefault(); else dirty = false; });
    $("wbframe").addEventListener("pointerdown", (e) => { if (e.target === $("wbframe") || e.target.id === "wb" || e.target.classList.contains("wbe-area")) { sel = -1; markSel(); inspector(); } });
    let rt; const onSize = () => { clearTimeout(rt); rt = setTimeout(() => { screen(); WB.fit(); }, 120); };
    new ResizeObserver(onSize).observe($("wbframe").parentElement); window.addEventListener("resize", onSize);
    palette(); dropZone(); setDirty(false); redraw();
  });
})();
