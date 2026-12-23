// Shared front-end helpers: announcements, live scoreboard + score chart, admin monitor.
(function () {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s);
  const el = (tag, attrs = {}, text) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") e.className = v; else e.setAttribute(k, v);
    }
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  };
  const svgEl = (tag, attrs = {}) => {
    const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    return e;
  };

  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---------- toasts
  const toastBox = $("#toasts");
  function wireToast(t, ms) {
    const close = () => { t.classList.add("hide"); setTimeout(() => t.remove(), 300); };
    const x = t.querySelector(".x"); if (x) x.addEventListener("click", close);
    if (ms) setTimeout(close, ms);
  }
  function toast(msg, cat = "info", ms = 7000, action) {
    if (!toastBox) return;
    const t = el("div", { class: "flash " + cat }); t.append(el("span", {}, msg));
    if (action) { const b = el("button", { class: "sm", type: "button" }, action.label); b.addEventListener("click", action.run); t.append(b); }
    t.append(el("button", { class: "x", type: "button", "aria-label": "Dismiss" }, "×"));
    toastBox.append(t); wireToast(t, ms);
  }
  document.querySelectorAll("#toasts .flash").forEach((t, i) => wireToast(t, 6000 + i * 800));

  // ---------- network: every poll shares this. Slows down when the server struggles or the tab is hidden.
  const offline = $("#offline"); let bad = 0;
  const getJSON = url => {
    const c = new AbortController(), k = setTimeout(() => c.abort(), 12000);
    return fetch(url, { signal: c.signal, headers: { "X-Requested-With": "fetch" } })
      .then(r => { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(d => { bad = 0; if (offline) offline.hidden = true; return d; },
            e => { bad++; if (offline && bad >= 3) offline.hidden = false; throw e; })
      .finally(() => clearTimeout(k));
  };
  function every(ms, fn) {
    let timer;
    const run = () => {
      clearTimeout(timer);
      if (document.hidden && !document.body.classList.contains("tv")) return;
      Promise.resolve(fn()).catch(() => {}).then(() => {
        clearTimeout(timer);
        timer = setTimeout(run, Math.min(60000, ms * Math.pow(2, Math.min(bad, 4))) * (0.85 + Math.random() * 0.3));
      });
    };
    document.addEventListener("visibilitychange", () => { if (!document.hidden) run(); });
    run();
  }

  // ---------- countdowns: the server clock decides, not the clock of this PC
  let skew = 0;
  const left = ends => {
    const n = Math.max(0, Math.round(ends - (Date.now() / 1000 + skew))), h = Math.floor(n / 3600), m = Math.floor(n % 3600 / 60), x = n % 60;
    return [n, (h ? h + ":" + String(m).padStart(2, "0") : m) + ":" + String(x).padStart(2, "0")];
  };
  function tickTimers() {
    document.querySelectorAll(".timer[data-ends]").forEach(t => {
      const [n, txt] = left(+t.dataset.ends); t.querySelector("b").textContent = txt;
      t.classList.toggle("soon", n <= 300); t.classList.toggle("last", n <= 60);
    });
  }
  setInterval(tickTimers, 1000);

  // ---------- one poll for round states, announcements and replies
  const isTV = document.body.classList.contains("tv");
  const bar = isTV ? null : $("#announce"), tvAnn = isTV ? $("#tv-announce") : null;
  let states = null, unread = null;
  // Plain text in, safe nodes out: web addresses become links, *words* become bold, line breaks are kept by CSS.
  function rich(text) {
    const f = document.createDocumentFragment();
    text.split(/(https?:\/\/[^\s<>"]+|\*[^*\n]+\*)/).forEach(t => {
      if (/^https?:/.test(t)) { const u = t.replace(/[.,;:!?)*]+$/, ""); f.append(el("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, u), t.slice(u.length)); }
      else if (/^\*[^*]+\*$/.test(t)) f.append(el("b", {}, t.slice(1, -1)));
      else if (t) f.append(t);
    });
    return f;
  }
  let annDrawn = null;
  const store = (k, v) => { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { /* private mode */ } return null; };
  function drawBox(list) {
    const id = String(list[0].id), choice = store("ann_box"), open = choice === "open:" + id || (choice !== "shut:" + id && !!document.body.dataset.team);
    bar.textContent = ""; bar.classList.toggle("shut", !open);
    const box = el("section", { class: "annbox", "aria-label": "Announcements" }), head = el("div", { class: "annhead" }), btn = el("button", { type: "button", class: "ghost", "aria-expanded": open }, open ? "Hide" : "Show");
    head.append(el("h2", {}, list.length > 1 ? "Announcements" : "Announcement"), el("span", { class: "annline" }, open ? "" : list[0].message), btn);
    btn.addEventListener("click", () => { store("ann_box", (open ? "shut:" : "open:") + id); drawBox(list); if (bar.querySelector("button")) bar.querySelector("button").focus(); });
    box.append(head);
    if (open) list.forEach(a => { const p = el("div", { class: "annmsg" }), tx = el("div", { class: "anntext" }); tx.append(rich(a.message)); p.append(el("time", {}, a.at.slice(0, 5)), tx); box.append(p); });
    bar.append(box);
  }
  function showAnnouncement(list) {
    [bar, tvAnn].forEach(b => { if (b) b.style.display = list.length ? (b === bar ? "block" : "flex") : "none"; });
    if (tvAnn && list.length) { tvAnn.className = "flash info"; tvAnn.textContent = "📣  " + list[0].message; }
    const key = JSON.stringify(list); if (!bar || key === annDrawn) return;      // redraw only on a change, so nobody loses a text selection
    annDrawn = key; try { sessionStorage.setItem("ann_last", key); } catch (e) { /* private mode */ }
    if (!list.length) { bar.textContent = ""; return; }
    drawBox(list);
    const id = String(list[0].id), first = store("ann_seen") !== id; store("ann_seen", id);
    if (first && !still && bar.firstChild.animate) bar.firstChild.animate([{ transform: "translateY(-14px)" }, { transform: "none" }], { duration: 350, easing: "ease-out" });
  }
  // An announcement marked as a pop-up opens until the team closes it once in this browser. It waits while someone is typing or another dialog is open.
  function popAnnouncement(list) {
    const a = list.find(x => x.popup); if (!a || !document.body.dataset.team || +store("ann_pop") >= a.id || document.querySelector("dialog[open]")) return;
    const f = document.activeElement; if (f && /^(INPUT|TEXTAREA|SELECT)$/.test(f.tagName) && f.value) return;      // the next poll tries again
    const seen = () => store("ann_pop", String(a.id));
    const url = ((a.message.match(/https?:\/\/[^\s<>"]+/) || [""])[0]).replace(/[.,;:!?)*]+$/, ""), own = url.startsWith(location.origin + "/");
    const d = el("dialog", { class: "annpop", "aria-labelledby": "annpop-t" }), tx = el("div", { class: "anntext" }), acts = el("div", { class: "annacts" });
    tx.append(rich(url && a.message.trim().endsWith(url) ? a.message.trim().slice(0, -url.length).trim() : a.message));
    const close = el("button", { type: "button", class: url ? "ghost" : "" }, url ? "Not now" : "OK"); close.addEventListener("click", () => d.close());
    if (url) { const go = el("a", Object.assign({ class: "btn", href: url }, own ? {} : { target: "_blank", rel: "noopener noreferrer" }), a.popup); go.addEventListener("click", () => { seen(); d.close(); }); acts.append(go); }
    acts.append(close); d.append(el("h2", { id: "annpop-t" }, "Announcement"), tx, acts);
    d.addEventListener("close", () => { seen(); d.remove(); }); document.body.append(d); d.showModal();
    if (!still && d.animate) d.animate([{ transform: "perspective(900px) translateY(28px) rotateX(-14deg)", opacity: 0 }, { transform: "none", opacity: 1 }], { duration: 380, easing: "cubic-bezier(.2,.8,.2,1)" });
  }
  try { const last = JSON.parse(sessionStorage.getItem("ann_last") || "[]"); if (last.length) showAnnouncement(last); } catch (e) { /* the poll below draws it */ }   // no jump when changing pages
  const badge = (id, n) => { const b = $(id); if (b && n !== undefined) { b.textContent = n; b.classList.toggle("zero", !n); } };
  every(8000, () => getJSON("/api/pulse").then(d => {
    skew = d.now - Date.now() / 1000;
    if (document.body.dataset.team && d.signed_in === false) { location.href = "/login"; return; }   // another device took over
    showAnnouncement(d.announcements); popAnnouncement(d.announcements);
    const next = d.rounds.filter(r => r.state === "open" && r.ends_at).sort((a, b) => a.ends_at - b.ends_at)[0];
    document.querySelectorAll(".js-timer").forEach(t => {
      t.hidden = !next; if (!next) { delete t.dataset.ends; return; }
      t.dataset.ends = next.ends_at; t.querySelector(".tl").textContent = next.name;
    });
    // Keep timers printed in the page in step when an organiser adds or removes minutes.
    tickTimers();
    const now = JSON.stringify(d.rounds.map(r => [r.id, r.state, r.ends_at]));
    if (states !== null && states !== now) {
      const before = new Map(JSON.parse(states).map(r => [r[0], r[1]]));
      d.rounds.forEach(r => { if (before.get(r.id) !== r.state && r.state !== "hidden") toast(r.name + (r.state === "open" ? " is open. Good luck!" : " is closed."), r.state === "open" ? "success" : "info"); });
      if (document.body.classList.contains("js-rounds")) setTimeout(() => location.reload(), 1200);
      else if ($("#flag-form") || $(".closed-banner")) toast("This page has changed.", "info", 0, { label: "Refresh", run: () => location.reload() });
    }
    states = now;
    badge("#n-tickets", d.tickets); badge("#n-reviews", d.reviews); badge("#n-certs", d.certs);
    if (d.score !== undefined && $("#my-score")) $("#my-score").textContent = d.score;
    if (d.unread !== undefined) {
      const dot = $("#help-dot"); if (dot) dot.hidden = !d.unread;
      if (unread !== null && d.unread > unread) toast("An organiser replied to your question.", "success", 0, { label: "Read", run: () => { location.href = "/help"; } });
      unread = d.unread;
    }
  }));

  // ---------- flag form: answers in place, and never loses what was typed
  const form = $("#flag-form");
  if (form) {
    const input = form.querySelector("input[name=flag]"), btn = form.querySelector("button"), msg = $("#flag-msg");
    const say = (t, cat) => { msg.hidden = false; msg.className = "flag-msg " + cat; msg.textContent = t; };
    const wait = ms => new Promise(r => setTimeout(r, ms));
    async function send() {
      for (let i = 0; ; i++) {
        try {
          const r = await fetch(form.action, { method: "POST", body: new FormData(form), headers: { "X-Requested-With": "fetch" } });
          if (r.redirected || r.status === 400) { location.reload(); return null; }
          if (r.status >= 500) throw new Error(r.status);
          return await r.json();
        } catch (e) {
          if (i >= 3) throw e;
          say("The server is busy. Trying again…", "wait"); await wait(800 * Math.pow(2, i) + Math.random() * 400);
        }
      }
    }
    form.addEventListener("submit", async e => {
      e.preventDefault(); if (btn.disabled) return;
      btn.disabled = true; say("Checking…", "wait");
      try {
        const d = await send(); if (!d) return;
        if (d.result === "correct") { msg.hidden = true; celebrate(d); return; }
        say(d.message, "bad");
        if (d.result === "already" || d.result === "closed") { setTimeout(() => location.reload(), 1200); return; }
        if (d.result === "wrong") {
          form.parentElement.classList.remove("shake"); void form.offsetWidth; form.parentElement.classList.add("shake");
          const t = $("#tries"), li = el("li"); t.hidden = false;
          li.append(el("span", { class: "mono dim" }, new Date().toLocaleTimeString("en-GB")), document.createTextNode(" "), el("code", {}, input.value)); t.querySelector("ul").prepend(li);
          input.select();
        }
      } catch (err) { say("Could not reach the server. Your answer is still in the box. Try again in a few seconds.", "bad"); }
      finally { btn.disabled = false; }
    });
    function celebrate(d) {
      const o = el("dialog", { class: "captured", "aria-label": "Flag captured" });
      const bonus = +form.dataset.bonus;
      const cv = window.Scene3D ? el("canvas", { class: "flag3d", "aria-hidden": "true" }) : null; if (cv) o.append(cv);
      o.append(el("div", { class: "burst" }), el("div", { class: "cap" }, "Flag captured"), el("h2", {}, form.dataset.title), el("div", { class: "plus" }, d.points),
        el("p", { class: "muted" }, "Your score is now " + d.score + "." + (bonus ? " Explain the fix for up to " + bonus + " more." : "")));
      const row = el("div", { class: "row2" }), stay = el("button", { type: "button", class: bonus ? "" : "ghost" }, bonus ? "Write the remedy" : "Stay here"), go = el("a", { class: "btn" + (bonus ? " ghost" : ""), href: form.dataset.next }, "Next challenge");
      stay.addEventListener("click", () => o.close()); o.addEventListener("close", () => location.reload());
      if (bonus) row.append(stay, go); else row.append(go, stay);
      o.append(row); document.body.append(o); o.showModal();
      if (cv) Scene3D.mount(cv, { racks: [{ label: "", units: [{ state: 2 }, { state: 2 }], flag: true, live: false }], pad: 2.2, sky: 1.2, raise: .25, intro: false, yaw: -.32, pitch: .1 });
      if ($("#my-score")) $("#my-score").textContent = d.score;
      const burst = o.querySelector(".burst");
      for (let i = 0; i < 44; i++) { const c = el("i"), a = Math.PI * 2 * i / 44; c.style.setProperty("--x", Math.cos(a) * (110 + Math.random() * 120) + "px"); c.style.setProperty("--y", Math.sin(a) * (80 + Math.random() * 90) + "px"); c.style.animationDelay = Math.random() * .12 + "s"; burst.append(c); }
      countUp(o.querySelector(".plus"), d.points);
    }
  }

  // ---------- notes, kept in this browser only
  const notes = $("#notes");
  if (notes) {
    const st = $("#note-state"); let k;
    try { notes.value = localStorage.getItem(notes.dataset.key) || ""; } catch (e) { st.textContent = "not saved in private mode"; }
    notes.addEventListener("input", () => { clearTimeout(k); st.textContent = "saving…"; k = setTimeout(() => { try { localStorage.setItem(notes.dataset.key, notes.value); st.textContent = "saved on this browser"; } catch (e) { st.textContent = "could not save"; } }, 400); });
  }

  // ---------- copy buttons on command blocks
  if (navigator.clipboard) document.querySelectorAll("main pre").forEach(p => {
    const w = el("div", { class: "copywrap" }); p.replaceWith(w); w.append(p);
    const b = el("button", { type: "button", class: "copy" }, "Copy"); w.append(b);
    b.addEventListener("click", () => navigator.clipboard.writeText(p.textContent.trim()).then(() => { b.textContent = "Copied"; setTimeout(() => { b.textContent = "Copy"; }, 1500); }, () => { b.textContent = "Press Ctrl C"; }));
  });

  // ---------- challenge filter
  const filter = $("#chal-filter"), search = $("#chal-search");
  if (filter) {
    let f = "";
    const apply = () => {
      const q = search.value.trim().toLowerCase(); let shown = 0;
      document.querySelectorAll(".round").forEach(r => {
        let n = 0; r.querySelectorAll(".chal").forEach(c => { const ok = (!f || c.dataset.s === f) && c.dataset.q.includes(q); c.hidden = !ok; if (ok) n++; });
        r.hidden = !n && !!(f || q); shown += n;
      });
      $("#chal-none").hidden = !!shown;
    };
    filter.querySelectorAll("button").forEach(b => b.addEventListener("click", () => { filter.querySelectorAll("button").forEach(o => o.classList.toggle("active", o === b)); f = b.dataset.f; apply(); }));
    search.addEventListener("input", apply);
  }

  // ---------- Ctrl K quick switcher
  let items = null, pal = null;
  function palette() {
    if (pal && pal.open) { pal.close(); return; }
    if (!pal) {
      pal = el("dialog", { class: "palette", "aria-label": "Search" });
      const inp = el("input", { type: "text", placeholder: "Go to…", "aria-label": "Go to" }), ul = el("ul"); let hits = [], at = 0;
      const draw = () => {
        const q = inp.value.trim().toLowerCase(); hits = (items || []).filter(i => (i.t + " " + i.k).toLowerCase().includes(q)).slice(0, 9); at = Math.min(at, Math.max(0, hits.length - 1)); ul.textContent = "";
        hits.forEach((h, i) => { const li = el("li"), a = el("a", { href: h.u, class: i === at ? "on" : "" }); a.append(el("span", {}, (h.done ? "✓ " : "") + h.t), el("small", {}, h.k)); li.append(a); ul.append(li); });
        if (!hits.length) ul.append(el("li", { class: "muted" }, items ? "Nothing found" : "Loading…"));
      };
      inp.addEventListener("input", () => { at = 0; draw(); });
      inp.addEventListener("keydown", e => {
        if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); at = (at + (e.key === "ArrowDown" ? 1 : hits.length - 1)) % (hits.length || 1); draw(); }
        if (e.key === "Enter" && hits[at]) { e.preventDefault(); location.href = hits[at].u; }
      });
      pal.addEventListener("click", e => { if (e.target === pal) pal.close(); });
      pal.append(inp, ul); document.body.append(pal); pal.draw = draw; pal.inp = inp;
    }
    pal.inp.value = ""; pal.draw(); pal.showModal(); pal.inp.focus();
    getJSON("/api/palette").then(d => { items = d; pal.draw(); }).catch(() => {});
  }
  document.querySelectorAll(".js-palette").forEach(b => b.addEventListener("click", palette));
  document.addEventListener("keydown", e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && $(".js-palette")) { e.preventDefault(); palette(); }
    if (e.key === "/" && search && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); search.focus(); }
  });

  // ---------- pages that redraw one block from the server
  const live = $("[data-refresh]");
  if (live) every(5000, () => {
    if (live.contains(document.activeElement) && document.activeElement !== document.body) return;
    return fetch(location.href, { headers: { "X-Requested-With": "fetch" } }).then(r => r.ok ? r.text() : Promise.reject(new Error(r.status))).then(t => {
      const n = new DOMParser().parseFromString(t, "text/html").getElementById(live.id); if (!n) { location.reload(); return; }
      const pos = [...live.querySelectorAll(".scroll")].map(x => x.scrollTop); live.replaceChildren(...n.childNodes);
      live.querySelectorAll(".scroll").forEach((x, i) => { x.scrollTop = pos[i] || 0; });
    });
  });

  // ---------- server health
  if ($("#health")) every(5000, () => getJSON("/admin/api/health").then(h => {
    const set = (id, pct, text) => { const c = $(id), b = c.querySelector(".progress span"); c.querySelector(".p").textContent = pct; b.style.width = pct + "%"; b.className = pct >= 85 ? "hot" : ""; c.querySelector(".t").textContent = text; };
    set("#h-cpu", h.cpu_pct, "load " + h.load.toFixed(2) + " on " + h.cpus + " cores");
    if (h.mem_total) set("#h-mem", Math.round(100 * h.mem_used / h.mem_total), h.mem_text);
    set("#h-disk", Math.round(100 * h.disk_used / h.disk_total), h.disk_text);
    $("#h-online").textContent = h.online; $("#h-subs").textContent = h.subs_min; $("#h-db").textContent = h.db_ms + " ms"; $("#h-size").textContent = h.db_text;
    $("#h-backup").textContent = h.backup_age === null ? "none yet" : h.backup_age < 90 ? "just now" : Math.round(h.backup_age / 60) + " min ago";
  }));

  // ---------- motion. Everything here is decoration: the page is complete without it.
  [".hero > *", ".stats > *", ".cols > *", ".cols-3 > *", ".meters > *"].forEach(q => document.querySelectorAll(q).forEach((e, i) => e.style.setProperty("--i", i)));
  document.querySelectorAll(".grid").forEach(g => g.querySelectorAll(".chal").forEach((e, i) => e.style.setProperty("--i", Math.min(i, 8))));
  // Entrances belong to the first load only: later refreshes must not replay them, and text must never stay faded on a slow machine.
  setTimeout(() => document.documentElement.classList.add("settled"), 1500);
  function countUp(node, to, from = 0) {
    if (still || from === to || document.hidden) { node.textContent = to; return; }
    const t0 = performance.now(), id = (node._run = (node._run || 0) + 1);
    const f = t => { if (node._run !== id) return; const k = Math.max(0, Math.min(1, (t - t0) / 800)); node.textContent = Math.round(from + (to - from) * (1 - Math.pow(1 - k, 3))); if (k < 1) requestAnimationFrame(f); };
    requestAnimationFrame(f); setTimeout(() => { if (node._run === id) { node._run++; node.textContent = to; } }, 1000);
  }
  document.querySelectorAll(".hero .kpi .value, .stat .n, .live-strip b").forEach(v => {
    const n = [...v.childNodes].find(x => x.nodeType === 3 && /^\s*#?\d+\s*$/.test(x.data)); if (!n) return;
    const pre = n.data.trim().startsWith("#") ? "#" : "", to = +n.data.trim().replace("#", ""), s = el("span", {}, to); n.replaceWith(document.createTextNode(pre), s); if (!pre) countUp(s, to);
  });
  // Software-rendered machines (many Kali VMs): if the first second is choppy, drop the animations.
  if (!still && !document.hidden) { let n = 0; let t0 = 0; const f = t => { t0 = t0 || t; n++; if (t - t0 < 1500) requestAnimationFrame(f); else if (n < 15 && !document.hidden && document.hasFocus()) document.documentElement.classList.add("calm"); }; setTimeout(() => requestAnimationFrame(f), 700); }

  // ---------- 3D: the server lab, challenge blocks that lean towards the pointer, the podium
  const lab = $("#lab"), labLogin = $("#lab-login"), force = /[?&]motion=full/.test(location.search);
  if (labLogin && window.Scene3D) {
    const all = n => Array.from({ length: n }, (_, i) => ({ state: 1 }));
    Scene3D.mount(labLogin, { force, area: $(".login-wrap"), rows: 6, step: 2.35, racks: [{ label: "CTF 1", units: all(6) }, { label: "CTF 2", units: all(5), flag: true }, { label: "CTF 3", units: all(6) }] });
  }
  if (lab && window.Scene3D) {
    const tip = $("#lab-tip"), btn = $("#lab-pause"), place = at => { tip.style.left = Math.max(110, Math.min(lab.clientWidth - 110, at[0])) + "px"; tip.style.top = Math.max(52, at[1]) + "px"; };
    const scene = Scene3D.mount(lab, { force, pick: true, area: $(".stage"), step: 2.3, onframe: place,
      racks: [...document.querySelectorAll(".round")].map(r => { const cs = [...r.querySelectorAll(".chal")], open = r.dataset.state === "open"; return { label: r.dataset.name, note: open ? "Open" : "Closed", open, live: open, flag: cs.length > 0 && cs.every(c => c.dataset.l === "2"),
        units: cs.map(c => ({ state: +c.dataset.l, next: "next" in c.dataset, href: c.href, title: c.querySelector(".title").textContent, pts: c.querySelector(".pts").textContent.trim() })) }; }),
      onhover: (u, at) => { tip.hidden = !u; if (!u) return; tip.textContent = ""; tip.append(el("b", {}, u.title), el("span", {}, u.pts + (u.state === 2 ? " · solved" : u.state === 3 ? " · in review" : ""))); tip.href = u.href; place(at); } });
    if (scene) { let p = false; try { p = localStorage.getItem("lab-paused") === "1"; } catch (e) { /* private mode */ }
      const set = v => { p = v; scene.pause(v); btn.textContent = v ? "Play" : "Pause"; btn.setAttribute("aria-pressed", v); try { localStorage.setItem("lab-paused", v ? "1" : "0"); } catch (e) { /* private mode */ } };
      if (still) btn.hidden = true; else { set(p); btn.addEventListener("click", () => set(!p)); } }
  }
  if (!still && matchMedia("(hover: hover)").matches) {
    document.querySelectorAll(".keys .chal").forEach(c => {
      c.addEventListener("pointermove", e => { const b = c.getBoundingClientRect(); c.style.setProperty("--ry", ((e.clientX - b.left) / b.width - .5) * 11 + "deg"); c.style.setProperty("--rx", (.5 - (e.clientY - b.top) / b.height) * 9 + "deg"); });
      c.addEventListener("pointerleave", () => { c.style.removeProperty("--rx"); c.style.removeProperty("--ry"); });
    });
    const pod = $("#podium"); if (pod) pod.parentElement.addEventListener("pointermove", e => pod.style.setProperty("--turn", ((e.clientX / innerWidth) - .5) * 12 + "deg"));
  }

  // ---------- projector clock
  const clock = $("#clock");
  if (clock) { const tick = () => { clock.textContent = new Date().toLocaleTimeString("en-GB"); }; tick(); setInterval(tick, 1000); }

  // ---------- score-over-time chart (step lines, crosshair tooltip)
  // Categorical slots, dark mode, validated against surface #171c27.
  const SLOTS = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"];
  // Colour follows the team, not its rank: a team keeps its slot while it stays on the chart.
  const assigned = new Map();
  function colorFor(series) {
    const used = new Set(), out = new Map();
    series.forEach(s => { const p = assigned.get(s.id); if (p !== undefined && !used.has(p)) { out.set(s.id, p); used.add(p); } });
    series.forEach(s => {
      if (out.has(s.id)) return;
      let slot = 0; while (used.has(slot)) slot++;
      out.set(s.id, slot); used.add(slot); assigned.set(s.id, slot);
    });
    return id => SLOTS[out.get(id) % SLOTS.length];
  }

  function drawChart(wrap, series, nowTs, tz) {
    wrap.textContent = "";
    if (!series.length) { wrap.append(el("p", { class: "muted" }, "No points scored yet.")); return; }
    const color = colorFor(series);
    // Draw at the container's real pixel width so axis text stays at its true size.
    const W = Math.max(320, Math.round(wrap.clientWidth || 900)), H = Math.round(Math.min(380, Math.max(240, W * 0.5)));
    const m = { l: 44, r: 16, t: 12, b: 28 };
    let t0 = Infinity, t1 = nowTs, maxY = 10, minY = 0;
    series.forEach(s => s.points.forEach(([t, y]) => { t0 = Math.min(t0, t); maxY = Math.max(maxY, y); minY = Math.min(minY, y); }));
    t0 -= 60; t1 = Math.max(t1, t0 + 300);
    const x = t => m.l + (t - t0) / (t1 - t0) * (W - m.l - m.r);
    const y = v => H - m.b - (v - minY) / (maxY - minY) * (H - m.t - m.b);
    const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Score over time for the top teams" });
    const grid = svgEl("g", { class: "grid" }), axis = svgEl("g", { class: "axis" });
    const step = Math.max(10, Math.ceil((maxY - minY) / 5 / 10) * 10);
    for (let v = Math.ceil(minY / step) * step; v <= maxY; v += step) {
      grid.append(svgEl("line", { x1: m.l, x2: W - m.r, y1: y(v), y2: y(v) }));
      const tx = svgEl("text", { x: m.l - 6, y: y(v) + 4, "text-anchor": "end" }); tx.textContent = v; axis.append(tx);
    }
    const fmt = t => { try { return new Date(t * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: tz }); } catch (e) { return new Date(t * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }); } };
    for (let i = 0; i <= 4; i++) {
      const t = t0 + (t1 - t0) * i / 4;
      const tx = svgEl("text", { x: x(t), y: H - 8, "text-anchor": i === 0 ? "start" : i === 4 ? "end" : "middle" });
      tx.textContent = fmt(t); axis.append(tx);
    }
    svg.append(grid, axis);
    series.forEach(s => {
      let d = `M${x(t0)},${y(0)}`, last = 0;
      s.points.forEach(([t, v]) => { d += ` H${x(t)} V${y(v)}`; last = v; });
      d += ` H${x(t1)}`;
      svg.append(svgEl("path", { d, fill: "none", stroke: color(s.id), "stroke-width": 2, "stroke-linejoin": "round" }));
      const lp = s.points[s.points.length - 1];
      if (lp) svg.append(svgEl("circle", { cx: x(lp[0]), cy: y(lp[1]), r: 4, fill: color(s.id), stroke: "#0e0e10", "stroke-width": 2 }));
    });
    const hair = svgEl("line", { y1: m.t, y2: H - m.b, stroke: "#8f939b", "stroke-width": 1, "stroke-dasharray": "3 3", visibility: "hidden" });
    svg.append(hair);
    wrap.append(svg);
    const tip = el("div", { class: "tooltip" }); wrap.append(tip);
    const valueAt = (s, t) => { let v = 0; for (const [pt, pv] of s.points) { if (pt <= t) v = pv; else break; } return v; };
    svg.addEventListener("pointermove", ev => {
      const r = svg.getBoundingClientRect();
      const px = (ev.clientX - r.left) / r.width * W;
      if (px < m.l || px > W - m.r) { hair.setAttribute("visibility", "hidden"); tip.style.display = "none"; return; }
      const t = t0 + (px - m.l) / (W - m.l - m.r) * (t1 - t0);
      hair.setAttribute("x1", px); hair.setAttribute("x2", px); hair.setAttribute("visibility", "visible");
      tip.textContent = "";
      tip.append(el("div", { class: "muted" }, fmt(t)));
      series.map(s => [s, valueAt(s, t)]).sort((a, b) => b[1] - a[1]).forEach(([s, v]) => {
        const row = el("div", { class: "r" });
        const k = el("span", { class: "key" }); k.style.background = color(s.id);
        row.append(k, el("b", {}, v), el("span", {}, s.name));
        tip.append(row);
      });
      tip.style.display = "block";
      const left = (ev.clientX - r.left) + 14;
      tip.style.left = Math.min(left, r.width - tip.offsetWidth - 4) + "px";
      tip.style.top = "8px";
    });
    svg.addEventListener("pointerleave", () => { hair.setAttribute("visibility", "hidden"); tip.style.display = "none"; });
    const legend = el("div", { class: "legend" });
    series.forEach(s => { const it = el("span"); const k = el("span", { class: "key" }); k.style.background = color(s.id); it.append(k, document.createTextNode(s.name)); legend.append(it); });
    wrap.append(legend);
  }

  // ---------- live scoreboard
  const board = $("#board");
  const avatar = (t, size) => { const a = el("span", { class: "avatar" }, t.initials); a.style.background = t.color; if (size) { a.style.width = a.style.height = size + "px"; } return a; };
  if (board) {
    let round = "";
    const live = board.dataset.live === "1";
    const tabs = document.querySelectorAll(".tabs button");
    tabs.forEach(b => b.addEventListener("click", () => {
      tabs.forEach(o => o.classList.remove("active")); b.classList.add("active");
      round = b.dataset.round; prevRanks = {}; prevScores = {}; refresh().catch(() => {});
    }));
    const body = $("#board tbody"), chart = $("#chart"), frozen = $("#frozen"), podium = $("#podium");
    let prevRanks = {}, prevScores = {}, moves = {};
    let podiumWas = {}, feedTop = null, firstDraw = true;
    function renderPodium(teams) {
      podium.textContent = "";
      [1, 0, 2].forEach(i => {
        const t = teams[i];
        const p = el("div", { class: (firstDraw ? "first " : "") + "p r" + (i + 1) + (t && t.score > 0 ? "" : " empty-slot") });
        p.append(el("div", { class: "medal" }, i + 1));
        if (t) {
          const tn = el("div", { class: "tn" }, t.name), score = el("div", { class: "ts" }, t.score);
          p.style.setProperty("--i", [4, 2, 0][i]); countUp(score, t.score, podiumWas[t.id] || 0); podiumWas[t.id] = t.score;
          p.append(tn, score, el("div", { class: "tm" }, t.solves + " solves · last " + t.last));
        } else p.append(el("div", { class: "tn dim" }, "—"), el("div", { class: "ts dim" }, "0"));
        p.append(el("i", { class: "f top" }), el("i", { class: "f sl" }), el("i", { class: "f sr" }));
        podium.append(p);
      });
    }
    function refresh() {
      const asked = round;
      const q = new URLSearchParams(); if (round) q.set("round", round); if (live) q.set("live", "1");
      return getJSON("/api/scoreboard?" + q).then(data => {
        if (asked !== round) return;
        const was = new Map([...body.children].map(r => [r.dataset.id, r.getBoundingClientRect().top]));
        body.textContent = "";
        // Avatars wear the same colour as the team's line on the chart (colour follows the team).
        const onChart = new Set(data.timeline.map(x => x.id)), cmap = colorFor(data.timeline);
        data.teams.forEach(t => { if (onChart.has(t.id)) t.color = cmap(t.id); });
        renderPodium(data.teams);
        if (!data.teams.length) { const tr = el("tr"); tr.append(el("td", { colspan: 5, class: "muted" }, "No teams yet.")); body.append(tr); }
        data.teams.forEach(t => {
          const tr = el("tr", t.id === data.me ? { class: "me" } : {});
          if (prevRanks[t.id] !== undefined && prevRanks[t.id] !== t.rank) moves[t.id] = { d: prevRanks[t.id] - t.rank, until: Date.now() + 30000 };
          if (prevScores[t.id] !== undefined && t.score > prevScores[t.id]) tr.classList.add("flash-up");
          const rank = el("td", { class: "rank" }, "#" + t.rank);
          const mv = moves[t.id];
          if (mv && mv.until > Date.now() && mv.d) rank.append(el("span", { class: "mv " + (mv.d > 0 ? "up" : "down") }, (mv.d > 0 ? "▲" : "▼") + Math.abs(mv.d)));
          const name = el("td"); const cell = el("div", { class: "tcell" }); cell.append(avatar(t), el("span", {}, t.name)); name.append(cell);
          const bar = el("td", { class: "bar" }); const pg = el("div", { class: "progress thin" }); const sp = el("span");
          sp.style.width = Math.max(0, Math.min(100, 100 * t.score / (data.max || 1))) + "%"; pg.append(sp); bar.append(pg);
          tr.dataset.id = t.id; tr.append(rank, name, el("td", { class: "num" }, t.solves), bar, el("td", { class: "num score" }, t.score));
          body.append(tr);
          prevRanks[t.id] = t.rank; prevScores[t.id] = t.score;
        });
        if (!still) [...body.children].forEach((r, i) => {
          const y = was.get(r.dataset.id), d = y === undefined ? null : y - r.getBoundingClientRect().top;
          if (d === null) r.animate([{ opacity: 0, transform: "translateX(-14px)" }, { opacity: 1, transform: "none" }], { duration: 350, delay: Math.min(i, 14) * 35, easing: "ease-out", fill: "backwards" });
          else if (Math.abs(d) > 2) r.animate([{ transform: `translateY(${d}px)` }, { transform: "none" }], { duration: 700, easing: "cubic-bezier(.2,.8,.2,1)" });
        });
        setTimeout(() => body.getAnimations({ subtree: true }).forEach(a => { if (a.playState !== "idle" && !a.animationName) a.finish(); }), 1500);
        firstDraw = false;
        if (frozen) { frozen.style.display = data.frozen ? "flex" : "none"; frozen.textContent = data.frozen ? `❄  Scoreboard frozen at ${data.freeze_at}. Final results will be revealed by the organisers.` : ""; }
        const lr = $("#live-round"), lrs = $("#live-round-sub"), liveNames = data.live.map(n => n.split("(")[0].trim());
        if (lr) { lr.textContent = ""; if (data.live.length) { lr.append(el("span", { class: "state open" }, liveNames.join(" + ") + " live")); } }
        if (lrs) lrs.textContent = data.live.length ? "· " + liveNames.join(" + ") + (liveNames.length > 1 ? " are" : " is") + " live" : "";
        const feed = $("#feed");
        if (feed) {
          feed.textContent = "";
          data.activity.forEach(a => { const li = el("li", feedTop && a.at > feedTop ? { class: "new" } : {}), tx = el("div", { class: "tx" }); tx.append(el("b", {}, a.team), document.createTextNode(" captured "), el("span", {}, a.chal)); li.append(avatar(a, 28), tx); if (a.first) li.append(el("span", { class: "pill" }, "First blood")); li.append(el("span", { class: "mono dim" }, a.at)); feed.append(li); });
          feedTop = data.activity.length ? data.activity[0].at : "00";
          if (!data.activity.length) feed.append(el("li", { class: "muted" }, "No captures yet."));
        }
        if (chart) drawChart(chart, data.timeline, data.frozen ? data.timeline.reduce((m, s) => Math.max(m, ...s.points.map(p => p[0])), 0) + 60 : data.now, data.tz);
      });
    }
    every(5000, refresh);
    // Projector: if the board is taller than the screen, glide down and back up slowly.
    if (document.body.classList.contains("tv")) {
      let dir = 1, pause = 0;
      setInterval(() => {
        const max = document.documentElement.scrollHeight - window.innerHeight;
        if (max <= 4) return;
        if (pause > 0) { pause--; return; }
        window.scrollBy(0, dir * 2);
        if ((dir > 0 && window.scrollY >= max - 1) || (dir < 0 && window.scrollY <= 0)) { dir = -dir; pause = 100; }
      }, 40);
    }
  }

  // ---------- admin live monitor
  const mon = $("#monitor");
  if (mon) {
    const fill = (id, rows, cols) => {
      const tb = $(id + " tbody"); if (!tb) return; tb.textContent = "";
      rows.forEach(r => { const tr = el("tr"); cols(r).forEach(c => tr.append(c)); tb.append(tr); });
    };
    const td = (t, cls) => el("td", cls ? { class: cls } : {}, t);
    const tag = (t, ok) => { const c = el("td"); c.append(el("span", { class: ok ? "tag-ok" : "tag-bad" }, t)); return c; };
    const tick = () => getJSON("/admin/api/feed").then(d => {
      const oc = $("#online-count"), pc = $("#pending-count");
      if (oc) oc.textContent = d.teams.filter(t => t.online).length + " / " + d.teams.length;
      if (pc) pc.textContent = d.pending;
      fill("#m-teams", d.teams, t => {
        const st = el("td"); st.append(el("span", { class: "dotline" + (t.online ? " on" : "") }), document.createTextNode(t.online ? "online" : "offline"));
        const name = el("td"); const a = el("a", { href: "/admin/teams/" + t.id, class: "tcell" }); a.style.display = "inline-flex"; a.style.gap = "9px"; a.style.alignItems = "center";
        const av = el("span", { class: "avatar" }, t.initials); av.style.background = t.color; av.style.width = av.style.height = "26px"; av.style.fontSize = "11px";
        a.append(av, document.createTextNode(t.name)); name.append(a);
        if (t.hidden) name.append(document.createTextNode(" (hidden)")); if (t.disabled) name.append(document.createTextNode(" (disabled)"));
        return [st, name, td(t.lab || "-", "mono"), td(t.ip || "-", "mono"), td(t.seen), td(t.score, "num")];
      });
      fill("#m-subs", d.submissions, s => [td(s.at, "mono dim"), td(s.team), td(s.chal), td(s.flag, "mono"), tag(s.correct ? "✔ correct" : "✘ wrong", s.correct), td(s.ip, "mono")]);
      fill("#m-logins", d.logins, l => { const n = td(l.team); n.title = l.ua; return [td(l.at, "mono dim"), n, tag(l.success ? "✔ success" : "✘ failed", l.success), td(l.ip, "mono")]; });
      fill("#m-hints", d.hints, h => [td(h.at, "mono dim"), td(h.team), td(h.chal), td("-" + h.cost, "num warn")]);
    });
    every(4000, tick);
  }

  // ---------- confirm buttons
  document.addEventListener("submit", e => {
    const msg = e.target.getAttribute("data-confirm");
    if (msg && !confirm(msg)) e.preventDefault();
  });
})();
