"use strict";

// --- appearance: here because it is the first thing to run, so that the page does not change color once painted ---
const LOOK_KEY = "sugaar-look", darkSystem = matchMedia("(prefers-color-scheme: dark)");
let look = { theme: "auto", picture: true };
try { look = { ...look, ...JSON.parse(localStorage.getItem(LOOK_KEY)) }; } catch { /* the usual one */ }
function dress(view) {
  if (view) { look = { theme: view.theme, picture: view.picture }; localStorage.setItem(LOOK_KEY, JSON.stringify(look)); }
  const e = document.documentElement;
  e.dataset.theme = look.theme === "light" || look.theme === "dark" ? look.theme : darkSystem.matches ? "dark" : "light";
  e.classList.toggle("picture", look.picture);
}
dress();
darkSystem.addEventListener("change", () => dress());

// Texts in each person's language. The English text is the identifier: if there is no translation, it is shown.
//   t("{n} row|{n} rows", { n })  gives safe HTML: the data is escaped and only <b>, <i>, <code> and <br> are formatting
//   txt("Close")                  the same as plain text, for textContent, titles set from code and files
//   m("Close")                    only marks a text that is translated later with t(...) or txt(...)
// The first argument is always a text in double quotes, so that the list of texts can be built from the code.
const esc = (x) => String(isMsg(x) ? txt(x) : x ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const m = (id) => id;
const raw = (html) => ({ html }); // HTML already made safe, to use as data
const isMsg = (x) => x !== null && typeof x === "object" && typeof x.id === "string";
let language = { code: "en", name: "English", messages: {} };
let locale = "en";

function pattern(id, n) {
  const forms = Object.hasOwn(language.messages, id) ? language.messages[id] : null, [one, many] = id.split("|");
  if (typeof forms === "string") return forms;
  if (forms) { const f = typeof n === "number" ? new Intl.PluralRules(locale).select(n) : "other"; return forms[f] ?? forms.other ?? one; }
  return many === undefined || n === 1 ? one : many;
}
// A message sent by Sugaar is { id, args }.
function fill(x, args, show, form) {
  if (isMsg(x)) { args = x.args; x = x.id; }
  return form.text(pattern(x, args?.n)).replace(/\{([a-z][a-z0-9_]*)\}/g, (hole, k) => (args && Object.hasOwn(args, k) ? value(args[k], show, form, args.sep) : hole));
}
function value(v, show, form, sep) {
  if (Array.isArray(v)) return v.map((x) => value(x, show, form)).join(typeof sep === "string" ? show(sep) : ", ");
  if (isMsg(v)) return fill(v, undefined, show, form);
  if (v !== null && typeof v === "object" && "html" in v) return form.html(v.html);
  return show(typeof v === "number" ? v.toLocaleString(locale) : v);
}
const plain = { text: (s) => s.replace(/<\/?(b|i|code)>/g, "").replace(/<br>/g, " "), html: (h) => { const d = document.createElement("template"); d.innerHTML = h; return d.content.textContent; } };
const safe = { text: (s) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`).replace(/&#60;(\/?(?:b|i|code)|br)&#62;/g, "<$1>"), html: (h) => h };
const t = (id, args) => fill(id, args, (x) => esc(x), safe);
const txt = (id, args) => fill(id, args, (x) => String(x ?? ""), plain);

// --- which language ---
const LANGUAGE_KEY = "sugaar-language";
let languages = [];
async function useLanguage(code) {
  languages = await fetch("/api/languages").then((r) => r.json()).catch(() => []);
  const has = (c) => languages.find((l) => l.code === c)?.code ?? languages.find((l) => l.code.split("-")[0] === c.split("-")[0])?.code;
  const wanted = [code, code === undefined ? localStorage.getItem(LANGUAGE_KEY) : "", ...navigator.languages].filter(Boolean).map(has).find(Boolean) ?? "en";
  if (wanted !== language.code || code !== undefined) {
    const l = await fetch(`/api/languages/${encodeURIComponent(wanted)}`).then((r) => (r.ok ? r.json() : null)).catch(() => null);
    if (l) language = l;
  }
  // Dates and numbers follow the region of the browser when it speaks the same language.
  locale = navigator.languages.find((l) => l.split("-")[0] === language.code.split("-")[0]) ?? language.code;
  try { new Intl.PluralRules(locale); } catch { locale = "en"; }
  document.documentElement.lang = language.code;
  document.documentElement.dir = ["ar", "fa", "he", "ur"].includes(language.code.split("-")[0]) ? "rtl" : "ltr";
  for (const e of document.querySelectorAll("[data-t]")) { e.dataset.id ??= e.textContent; e.textContent = txt(e.dataset.id); }
  for (const e of document.querySelectorAll("[data-t-label]")) { e.dataset.label ??= e.getAttribute("aria-label"); e.setAttribute("aria-label", txt(e.dataset.label)); }
  for (const e of document.querySelectorAll("[data-t-title]")) { e.dataset.titleId ??= e.title; e.title = txt(e.dataset.titleId); }
}
