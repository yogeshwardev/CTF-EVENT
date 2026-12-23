{
  const rig = document.getElementById("rig"), stage = document.getElementById("stage"), say = document.getElementById("say");
  const panes = [...rig.children], picks = [...document.querySelectorAll(".picks button")], still = matchMedia("(prefers-reduced-motion: reduce)");
  const front = i => { panes.forEach((p, k) => { p.dataset.pos = (k - i + panes.length) % panes.length; }); picks.forEach((b, k) => b.setAttribute("aria-pressed", k === i)); };
  picks.forEach((b, i) => b.addEventListener("click", () => front(i)));
  panes.forEach((p, i) => p.addEventListener("click", () => front(i)));

  // The panels sway slowly and lean towards the pointer. Nothing runs while they are off screen.
  let mx = 0, my = 0, x = 0, y = 0, on = false;
  addEventListener("pointermove", e => { if (e.pointerType === "mouse") { mx = e.clientX / innerWidth - .5; my = e.clientY / innerHeight - .5; } }, { passive: true });
  const step = t => {
    if (!on || still.matches) return;
    x += (mx - x) * .06; y += (my - y) * .06;
    rig.style.setProperty("--ry", (-20 + x * 16 + Math.sin(t / 2600) * 4).toFixed(2) + "deg");
    rig.style.setProperty("--rx", (7 - y * 10 + Math.cos(t / 3400) * 1.6).toFixed(2) + "deg");
    requestAnimationFrame(step);
  };
  const seen = new IntersectionObserver(l => { const v = l[l.length - 1].isIntersecting; if (v && !on) { on = true; requestAnimationFrame(step); } else if (!v) on = false; });
  seen.observe(stage);

  document.querySelectorAll("[data-copy]").forEach(b => b.addEventListener("click", async () => {
    let ok = true; try { await navigator.clipboard.writeText("7569363309"); } catch (e) { ok = false; }
    b.textContent = ok ? "Copied" : "75693 63309"; say.textContent = ok ? "Number copied" : "The number is 75693 63309";
    setTimeout(() => { b.textContent = "Copy number"; }, 2500);
  }));
}
