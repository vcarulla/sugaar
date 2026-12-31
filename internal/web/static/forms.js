"use strict";
// The window where things are edited, and its fields.
// The title, the help and the extra attributes are safe HTML; the texts of the options are plain.
const field = (n, title, v, extra = "", help = "") => `<label for="e-${n}">${title}<input id="e-${n}" name="${n}" value="${esc(v)}" ${extra}>${help && `<small>${help}</small>`}</label>`;
const option = (n, title, vs, v) => `<label for="e-${n}">${title}<select id="e-${n}" name="${n}">${vs.map(([k, x]) => `<option value="${esc(k)}"${k === v ? " selected" : ""}>${esc(x)}</option>`).join("")}</select></label>`;
// A window with a form. `send` gets what was written: if it fails, the window stays open and says why. It also stays
// if it answers false.
function dialog(title, body, action, send, more = "") {
  const e = $("#editor");
  e.innerHTML = `<form><h2>${title}</h2>${body}<p class="error" role="alert" hidden></p><div class="footer">${more}<button type="button" data-close>${t("Cancel")}</button><button class="primary">${action}</button></div></form>`;
  const f = e.firstElementChild;
  // A field with an error inside a closed «More details» would block saving without showing why.
  f.addEventListener("invalid", (ev) => { const d = ev.target.closest("details"); if (d) d.open = true; }, { capture: true });
  f.onsubmit = (ev) => { ev.preventDefault(); attempt(f, () => send(Object.fromEntries(new FormData(f)))); };
  if (!e.open) e.showModal();
  return f;
}
async function attempt(f, work) {
  const buttons = f.querySelectorAll(".footer button:not([data-close])"), err = $(".error", f);
  for (const b of buttons) b.disabled = true;
  err.hidden = true;
  try {
    if ((await work()) !== false && f.isConnected) $("#editor").close(); // meanwhile another one may have been opened
  } catch (x) { err.textContent = x.message; err.hidden = false; }
  for (const b of buttons) b.disabled = false;
}
// Edits something that is saved: `build` makes the request out of the fields. With `original` it can be deleted too.
function edit(which, original, title, body, build) {
  const send = async (row, ready) => {
    const state = await ask(`/api/${which}`, build ? await build(row) : { ...(row && { row }), ...(original && { original }) });
    batch.clear(); if ($("#card").open) $("#card").close();
    show(state, ready); complete();
  };
  const f = dialog(title, body, t("Save"), (row) => send(row, txt("Saved.")), original ? `<button type="button" class="danger" data-delete>${t("Delete")}</button>` : "");
  const b = $("[data-delete]", f);
  if (b) b.onclick = () => { if (sure(b, txt("Click again to delete"))) attempt(f, () => send(null, txt("Deleted."))); };
}
// The same limits the program checks. An earlier value outside them can be left as it is.
const range = (v, min, max) => `min="${v && v < min ? v : min}" max="${v && v > max ? v : max}"`;
function environmentField(id, v, empty = txt("Not stated"), help = t("All its products and vulnerabilities inherit it. It is used to filter; it does not change priorities.")) {
  const xs = [...new Set([...S.settings.environments, ...environments(), ...(v ? [v] : [])])];
  return `<label for="${id}">${t("Environment")}<select id="${id}" name="environment" data-environment><option value=""${v ? "" : " selected"}>${esc(empty)}</option>${xs.map((x) => `<option value="${esc(x)}"${x === v ? " selected" : ""}>${esc(environmentName(x))}</option>`).join("")}<option value="other" data-other>${t("Other…")}</option></select>${help && `<small>${help}</small>`}</label>`;
}
const hasChanges = (f) => [...f.querySelectorAll("input, select, textarea")].some(touched);
const touched = (x) => (x.type === "checkbox" ? x.checked !== x.defaultChecked : x.options ? [...x.options].some((o) => o.selected !== o.defaultSelected) && [...x.options].some((o) => o.defaultSelected) : x.value !== x.defaultValue);
// At the maximum length the browser stops writing without saying anything.
document.addEventListener("input", ({ target: c }) => {
  if (!(c.maxLength > 0)) return;
  const id = c.id + "-cap", full = c.value.length >= c.maxLength, x = document.getElementById(id);
  if (!full) x?.remove();
  else if (!x) c.insertAdjacentHTML("afterend", `<small id="${esc(id)}" class="cap" role="status">${t("You reached the limit: {n} character.|You reached the limit: {n} characters.", { n: c.maxLength })}</small>`);
});

// --- suggestions while typing ---
// The list below a field, used with the keyboard or the mouse. `first`: Enter takes the first one if none was pointed at.
function listBox(c, ul, { open, choose, closed, first }) {
  let focused = -1;
  for (const [k, v] of Object.entries({ role: "combobox", autocomplete: "off", "aria-autocomplete": "list", "aria-expanded": "false", "aria-controls": ul.id })) c.setAttribute(k, v);
  const close = () => { closed?.(); ul.hidden = true; focused = -1; c.setAttribute("aria-expanded", "false"); c.removeAttribute("aria-activedescendant"); };
  const pick = (n) => { choose(n); close(); };
  // Each option is its safe HTML and whether it is a new one.
  const fill = (options) => {
    ul.innerHTML = options.map(([html, fresh], n) => `<li role="option" id="${ul.id}-${n}" data-n="${n}" aria-selected="false"${fresh ? ' class="fresh"' : ""}>${html}</li>`).join("");
    focused = -1; ul.hidden = false; ul.scrollTop = 0; c.setAttribute("aria-expanded", "true");
  };
  c.addEventListener("blur", close);
  c.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !ul.hidden) { e.preventDefault(); e.stopPropagation(); return close(); }
    if (e.key === "Enter" && !ul.hidden && (first || focused >= 0)) { e.preventDefault(); return pick(Math.max(focused, 0)); }
    if (c.readOnly || (e.key !== "ArrowDown" && e.key !== "ArrowUp")) return;
    e.preventDefault();
    if (ul.hidden) return open();
    const ls = [...ul.children];
    focused = (focused + (e.key === "ArrowDown" ? 1 : focused < 0 ? 0 : -1) + ls.length) % ls.length;
    ls.forEach((l, n) => l.setAttribute("aria-selected", n === focused));
    c.setAttribute("aria-activedescendant", ls[focused].id); ls[focused].scrollIntoView({ block: "nearest" });
  });
  ul.addEventListener("mousedown", (e) => { e.preventDefault(); const l = e.target.closest("li"); if (l) pick(Number(l.dataset.n)); });
  return { fill, close };
}
// A text field with suggestions. You can choose one or write something new; `fresh` says how a new one is shown.
const withList = (input) => `<div class="combo">${input}<ul role="listbox" hidden></ul></div>`;
function suggest(c, options, fresh) {
  const ul = c.closest(".combo").querySelector("ul");
  let xs = [];
  ul.id = c.id + "-list"; ul.setAttribute("aria-label", txt("Suggestions"));
  const open = (all = options.includes(c.value)) => {
    const q = c.value.trim(), b = q.toLowerCase();
    xs = options.filter((x) => all || x.toLowerCase().includes(b));
    const known = xs.length;
    if (q && !options.some((x) => x.toLowerCase() === b)) xs.push(q);
    if (!xs.length) return box.close();
    box.fill(xs.map((x, n) => (n < known ? [esc(x)] : [fresh(x), true])));
  };
  const box = listBox(c, ul, { open, choose: (n) => (c.value = xs[n]) });
  c.addEventListener("click", () => { if (ul.hidden && !c.readOnly) open(); });
  c.addEventListener("input", () => open(false));
}
const newHost = (x) => t("New host: <b>{name}</b>", { name: x });
const KINDS = { catalog: m("Verified"), own: m("Own"), host: m("Physical device"), declared: m("Declared by the vendor") };
// Product search: it suggests while you type, from the lists already on this computer.
function searchBox(product) {
  return `<div class="combo"><label for="e-prod">${t("Product")}<input id="e-prod" aria-describedby="e-chosen" autocomplete="off" spellcheck="false" required maxlength="100" value="${esc(displayName(product))}" placeholder="${t("For example: {example}", { example: "Apache, Chrome, FortiOS" })}"></label>
<ul id="e-list" role="listbox" aria-label="${t("Products")}" hidden></ul><small id="e-chosen" aria-live="polite"></small><input type="hidden" name="product" id="e-id" value="${esc(product)}"></div>`;
}
function enableSearch() {
  const c = $("#e-prod"), id = $("#e-id"), info = $("#e-chosen");
  let xs = [], turn = 0, timer;
  const about = (x) => [x.vendor, Object.hasOwn(KINDS, x.kind) ? txt(KINDS[x.kind]) : "", x.cves ? txt("{n} published vulnerability|{n} published vulnerabilities", { n: x.cves }) : ""].filter(Boolean).join(" · ");
  const inform = (x) => { info.textContent = !id.value ? "" : unlisted(id.value) ? txt("It does not come from the lists: it is saved without being assessed.") : x ? about(x) : ""; };
  const open = async () => {
    const q = c.value.trim();
    if (q.length < 2) return box.close();
    const mine = ++turn;
    let r = [];
    try { r = await ask("/api/products?q=" + encodeURIComponent(q)); } catch (x) { info.textContent = x.message; }
    if (mine !== turn || !c.isConnected) return;
    xs = [...r, { product: "unlisted:" + q, name: q, kind: "unlisted" }];
    const why = !S.sources.nvd.time ? t("The lists are still being downloaded. It is saved without being assessed.") : r.length ? t("If it is none of the above. It is saved without being assessed.") : t("It is not in the lists. It is saved without being assessed.");
    box.fill([...r.map((x) => [`<b>${esc(x.name)}</b><small>${esc(about(x))}</small>`]), [`<b>${t("Add «{name}» by hand", { name: q })}</b><small>${why}</small>`]]);
  };
  const box = listBox(c, $("#e-list"), { open, first: true, closed: () => { turn++; clearTimeout(timer); },
    choose: (n) => { const x = xs[n]; id.value = x.product; c.value = x.name; c.setCustomValidity(""); inform(x); } });
  c.addEventListener("input", () => { id.value = ""; inform(); c.setCustomValidity(txt("Choose a product from the list, or the last option to add it by hand.")); clearTimeout(timer); timer = setTimeout(open, 120); });
  inform();
}
