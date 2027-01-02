"use strict";
// Moving around, painting, and keeping up with what changes.
const ICONS = { summary: "dashboard", vulnerabilities: "vulnerabilities", hosts: "asset", inventory: "inventory", decisions: "filter", changes: "history", log: "reports", sources: "sources" };
const SECTIONS = { summary: m("Summary"), vulnerabilities: m("Vulnerabilities"), hosts: m("Hosts"), inventory: m("Inventory"), decisions: m("Decisions"), changes: m("Changes"), log: m("Log"), sources: m("Sources") };
// Opened from the menu: they are not two more tabs.
const TITLES = { ...SECTIONS, account: m("User settings"), settings: m("Sugaar settings"), about: m("About Sugaar") };
const noInternet = () => !S.task.active && !!S.task.offline;
// If a new product does not have its vulnerabilities downloaded yet, it gets them.
const complete = () => { if (!S.task.active && !S.sources.nvd.time && !disabled("nvd") && S.settings.updates.mode !== "manual") update(); };
function path() {
  const [s, q] = location.hash.slice(1).split("?");
  return { s: Object.hasOwn(TITLES, s) ? s : "summary", q: Object.fromEntries(new URLSearchParams(q || "")) };
}
const href = (s, q = {}) => `#${s}?${esc(new URLSearchParams(q))}`;
function setFilters(change) {
  const q = { ...path().q, ...change };
  if (!("page" in change)) { delete q.page; if (!("o" in change)) batch.clear(); }
  for (const k in q) if (!q[k]) delete q[k];
  history.replaceState(null, "", `#${path().s}?${new URLSearchParams(q)}`);
}
function paint(alone = false) {
  onItsOwn = alone;
  painted = S;
  dress(S.view); ADDONS.load();
  // The search boxes are rebuilt with what was typed, which lives in the address: only the cursor has to be put back.
  const b = searching() ? document.activeElement : null, cursor = b && [b.id, b.selectionStart, b.selectionEnd];
  const { s, q } = path();
  $("#nav").innerHTML = Object.entries(SECTIONS).map(([k, x]) => `<a href="#${k}"${k === s ? ' aria-current="page"' : ""}><svg class="ic" aria-hidden="true"><use href="#i-${ICONS[k]}"/></svg>${t(x)}</a>`).join("");
  document.title = `${txt(TITLES[s])} · Sugaar`;
  $("#main").innerHTML = (S.sources.nvd.time && noInternet() ? `<p class="note">${t("<b>No internet connection.</b> You are seeing the last data saved: vulnerabilities published later do not appear.")} <button class="link" data-update>${t("Try now")}</button></p>` : "") + (S.inventory.length && !S.sources.nvd.time && !disabled("nvd") && s !== "summary" ? `<p class="note">${t("<b>Incomplete data.</b> The first download has not finished: vulnerabilities may still be missing.")}</p>` : "") + (s === "sources" ? "" : sourcesNotice()) + VIEWS[s](q);
  AFTER[s]?.(q);
  onItsOwn = false;
  if (cursor) { const n = document.getElementById(cursor[0]); n?.focus({ preventScroll: true }); n?.setSelectionRange(cursor[1], cursor[2]); }
  countBatch();
  const f = S.sources, h = Math.min(...["kev", "epss", "nvd"].filter((k) => !disabled(k)).map((k) => f[k].time), ...f.patches.map((p) => p.time));
  $("#freshness").textContent = Number.isFinite(h) && h ? txt("Data from {date}", { date: whenAt(h) }) : downloads() ? txt("Data missing") : txt("Public lists turned off");
  const { mode } = S.settings.updates;
  $("#freshness").title = S.settings.paused || mode === "manual" ? txt("The data is updated only when you ask. See the sources") : mode === "auto" ? txt("The data updates on its own. See the sources") : txt("The data updates on the schedule chosen in Sugaar settings. See the sources");
  $("#freshness").classList.toggle("old", !(h > Date.now() / 1000 - 72 * 3600));
}
const update = (force = false) => start("/api/update", { force });
function poll() {
  clearTimeout(pollTimer);
  const task = S.task, a = $("#progress");
  for (const b of document.querySelectorAll("#force, [data-update]")) b.disabled = task.active;
  a.hidden = !task.active;
  if (!task.active) return;
  $("i", a).style.width = (task.total ? (100 * task.done) / task.total : 0) + "%";
  $("span", a).textContent = [txt("Downloading public lists: {done} of {total}.", { done: task.done, total: task.total || "…" }), say(task.lines.at(-1)), txt("You can keep using the page.")].filter(Boolean).join(" ");
  pollTimer = setTimeout(async () => {
    try { S.task = await ask("/api/task"); } catch { if (document.body.classList.contains("signed-out")) return; notify(txt("The connection to Sugaar was lost. Is it still open?")); }
    if (S.task.active) return poll();
    const errors = S.task.errors, previous = S, n = await ask("/api/refresh");
    if (S === previous) S = n; // if something was saved meanwhile, what was saved is newer
    else S.task = n.task;
    poll(); conn(); if (!busy()) paint(true);
    notify(noInternet() ? txt("There is no internet connection.") : errors.length ? txt("Finished with {n} error: {first}|Finished with {n} errors: {first}", { n: errors.length, first: errors[0] }) : txt("Data up to date."));
  }, 2000);
}
let watching = false;
// Nothing is repainted while someone is typing, choosing rows or has a window open.
const searching = () => !!document.activeElement?.matches('#main input[type="search"]');
const busy = () => !!$("dialog[open]") || batch.size > 0 || (!searching() && !!document.activeElement?.matches("#main :is(input, select, textarea)")) || [...document.querySelectorAll("#main form :is(input, select, textarea)")].some(touched);
async function watch() {
  if (watching || !S || document.hidden || document.body.classList.contains("signed-out")) return;
  watching = true;
  try {
    if (S !== painted && !busy()) paint(true);
    const task = await ask("/api/task");
    if (task.active && !S.task.active) { S.task = task; poll(); }
    if ((task.mark !== S.mark || (!task.active && task.data !== S.data)) && (!busy() || $("#g-state"))) {
      const previous = S, before = S.agents.list, n = await ask("/api/refresh");
      if (S !== previous) return; // something was saved meanwhile: this answer may be old
      if (busy() && !$("#g-state")) return;
      S = n; poll(); conn(); if (!busy()) paint(true);
      const added = S.agents.list.filter((a) => a.seen && !a.local && !before.find((x) => x.host === a.host)?.seen);
      if (added.length) notify(txt("Connected and already reporting: {list}.", { list: added.map((a) => a.host) }));
    }
  } catch { /* if Sugaar was closed, it tries again */ } finally { watching = false; }
}
setInterval(watch, 4000);
document.addEventListener("visibilitychange", watch);
document.addEventListener("change", (e) => {
  if (e.target.matches("[data-environment]") && e.target.selectedOptions[0].dataset.other !== undefined) {
    const { id } = e.target;
    e.target.outerHTML = `<input id="${id}" name="environment" maxlength="60" placeholder="${t("For example: North branch")}">`;
    return document.getElementById(id).focus();
  }
  const d = e.target.dataset;
  const ks = d.mark ? [d.mark] : d.select ? JSON.parse(d.select) : null;
  if (!ks) return;
  for (const k of ks) e.target.checked ? batch.add(k) : batch.delete(k);
  countBatch();
});
document.addEventListener("submit", (e) => { for (const x of e.target.querySelectorAll('input[name="environment"]')) x.value = environmentId(x.value); }, { capture: true });
document.addEventListener("click", (e) => {
  const b = e.target.closest("button"); if (!b) return;
  const d = b.dataset;
  if (d.batch) applyBatch(b);
  else if (d.cve) card(d.cve);
  else if ("close" in d) b.closest("dialog").close();
  else if (d.source) editSource(d.source);
  else if (d.custom) editCustom(d.custom);
  else if (d.drop) { if (sure(b, txt("Click again to remove"))) submit("/api/sources/custom/remove", { id: Number(d.drop) }, txt("Source removed.")); }
  else if (d.accept) { if (sure(b, txt("Click again to accept the change"))) start("/api/update", { accept: [d.accept] }); }
  else if (d.link) {
    const i = S.inventory.find((x) => String(x.id) === d.link);
    b.disabled = true;
    ask("/api/inventory", { row: { ...i, product: S.link[i.product] }, original: i }).then((x) => { show(x, txt("Linked: it is assessed from now on.")); complete(); }, (x) => { b.disabled = false; notify(x.message); });
  }
  else if (d.rest) showMore(b);
  else if ("log" in d) exportLog();
  else if ("update" in d) { b.disabled = true; update(); }
  else if ("add" in d) addHost(d.add);
  else if (b.id === "import") importRows();
  else if (d.inv) editInventory(S.inventory.find((i) => String(i.id) === d.inv));
  else if (d.dec) editDecision(S.decisions.find((x) => String(x.id) === d.dec));
  else if (d.reviewed) { const x = S.suspicions.find((y) => String(y.id) === d.reviewed); submit("/api/suspicions/review", { id: x.id, times: x.times }, txt("Notice reviewed.")); }
  else if (d.decide) decide(d.decide, d.comp);
  else if (d.download) exportFindings(d.download);
  else if (d.page) { setFilters({ page: d.page }); joinList(() => scrollTo(0, 0)); }
  else if (d.sort) { const q = path().q, down = /cvss|epss|published/.test(d.sort), same = q.o === d.sort; setFilters({ o: d.sort, d: (same ? !q.d : down) ? "1" : "" }); joinList(() => $(`[data-sort=${d.sort}]`)?.focus()); }
  else if (d.setting?.includes(":")) { if (!/^(add|language):remove:/.test(d.setting) || sure(b, txt("Click again to remove"))) ADDONS.act(d.setting); }
  else if (d.program) programAction(b);
  else if (d.dismiss) submit("/api/news/dismiss", { version: d.dismiss }, txt("You will not be told about this version again."));
  else if (d.ask) submit("/api/agents/ask", { host: d.ask }, txt("Asked. It arrives within five minutes, if the host is on."));
  else if ("fixed" in d) exportFixed(d.fixed);
  else if (d.setting?.startsWith("pace-")) editPace(d.setting.slice(5));
  else if (d.setting) SETTINGS[d.setting]();
  else if (d.env) environmentAction(b);
  else if ("clear" in d) location.hash = "vulnerabilities";
});
$("#card").addEventListener("click", (e) => { const r = e.currentTarget.getBoundingClientRect(); if (e.target === e.currentTarget && (e.clientX < r.left || e.clientX > r.right)) e.currentTarget.close(); });
$("#logout").onclick = signOut;
$("#quit").onclick = (e) => { if (sure(e.target, txt("Click again to close"))) quit(); };
$("#menu").addEventListener("toggle", (e) => { if (e.target.open) return; const b = $("#quit"); delete b.dataset.sure; b.textContent = txt("Close Sugaar"); });
$("#open-settings").onclick = () => { $("#menu").open = false; location.hash = "settings"; };
$("#open-about").onclick = () => { $("#menu").open = false; location.hash = "about"; };
$("#open-account").onclick = () => { $("#menu").open = false; location.hash = "account"; };
addEventListener("hashchange", () => { if (!S) return location.hash.startsWith("#signup=") ? location.reload() : undefined; batch.clear(); shown = null; $("#tooltip").hidden = true; paint(); scrollTo(0, 0); });
(async () => {
  try {
    await useLanguage();
    const { signup: first, user, version, build } = await ask("/api/session");
    PROGRAM.version = version; PROGRAM.build = build;
    if (user) await signIn();
    else signInPage(first, first ? new URLSearchParams(location.hash.slice(1)).get("signup") : "");
  } catch (e) { if (!document.body.classList.contains("signed-out") || !$("#gate")) $("#main").innerHTML = `<h1>${t("The data could not be read")}</h1><p>${esc(e.message)}</p>`; }
})();
