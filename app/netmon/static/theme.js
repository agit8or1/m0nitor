// Light / dark / system theme. Loaded in <head> so the saved choice applies before first paint (no wrong-theme flash).
"use strict";
(() => {
  const KEY = "nm.theme", root = document.documentElement;
  const get = () => { try { return localStorage.getItem(KEY) || "auto"; } catch (_) { return "auto"; } };
  const apply = (m) => { if (m === "light" || m === "dark") root.dataset.theme = m; else delete root.dataset.theme; };
  apply(get());
  const set = (m) => {
    try { localStorage.setItem(KEY, m); } catch (_) { /* private mode: applies to this page only */ }
    apply(m); window.dispatchEvent(new Event("nm-theme"));
  };
  // "System" follows the OS; re-render charts when the OS flips while that is selected
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => { if (get() === "auto") window.dispatchEvent(new Event("nm-theme")); });
  // Map animation: by default it follows the device's reduce-motion request (Windows "Animation effects" off, and
  // Remote Desktop sessions, which report it too); "on" animates anyway in this browser. Read by map.js / flowmap.js.
  const MKEY = "nm.motion", asks = window.matchMedia("(prefers-reduced-motion: reduce)");
  const mget = () => { try { return localStorage.getItem(MKEY) === "on" ? "on" : "auto"; } catch (_) { return "auto"; } };
  if (mget() === "on") root.dataset.motion = "on";
  window.NMMotion = {
    deviceAsks: () => asks.matches,
    forced: () => mget() === "on",
    reduce: () => asks.matches && mget() !== "on",
    set: (on) => { try { if (on) localStorage.setItem(MKEY, "on"); else localStorage.removeItem(MKEY); } catch (_) { /* private mode */ }
      location.reload(); },
  };
  document.addEventListener("DOMContentLoaded", () => document.querySelectorAll("select[data-theme-toggle]").forEach((s) => {
    s.value = get();
    s.addEventListener("change", () => set(s.value));
  }));
})();
