"use strict";
// What every part of the page uses: texts, dates, the server and the names of things.
const $ = (s, d = document) => d.querySelector(s);
let S, pollTimer;
let painted = null; // the state on screen
// Rows chosen to work on together. Emptied when the section or the filters change.
const batch = new Set();
// Each section, by its name: how it is painted and what is connected afterwards.
const VIEWS = {}, AFTER = {};
// What Sugaar sends can be a message, to be translated, or data, to be shown as it is.
const say = (x) => (isMsg(x) ? txt(x) : String(x ?? ""));
// Text a person wrote: with no spaces, it is broken so as not to stretch the table.
const typed = (x) => `<span class="typed">${esc(x)}</span>`;
let dateFormat = {};
// Dates come as year-month-day, with no time: UTC on both sides keeps the same day in every time zone.
function date(s) {
  if (s === "?") return txt("unknown date");
  const p = /^(\d{4})-(\d\d)-(\d\d)$/.exec(s || "");
  if (!p) return s || "—";
  if (dateFormat.locale !== locale) dateFormat = { locale, f: new Intl.DateTimeFormat(locale, { timeZone: "UTC", year: "numeric", month: "2-digit", day: "2-digit" }) };
  return dateFormat.f.format(Date.UTC(p[1], p[2] - 1, p[3]));
}
const pct = (x) => x.toLocaleString(locale, { style: "percent", maximumFractionDigits: x < 0.01 ? 2 : 1 });
const num = (x) => Number(x).toLocaleString(locale);
const score = (c) => (c == null ? "—" : Number(c).toLocaleString(locale, { minimumFractionDigits: 1 }));
// What a host does on its own is logged as "agent: <host>".
const who = (user) => (user.startsWith("agent: ") ? txt("agent: {host}", { host: user.slice(7) }) : user);
const moment = (x) => new Date(x).toLocaleString(locale, { dateStyle: "short", timeStyle: "short" });
const whenAt = (secs) => (secs ? moment(secs * 1000) : txt("never"));
const P = (n) => `<span class="p p${n}">P${n}</span>`;
// The text of a code, as safe HTML or plain. A code that is not in the table is shown as it is.
const label = (table, k) => (Object.hasOwn(table, k) ? t(table[k]) : esc(k));
const labelText = (table, k) => (Object.hasOwn(table, k) ? txt(table[k]) : say(k));
const list = (xs) => xs.map((x) => x?.html ?? esc(x)).join(", ");
// The first ones of a list and how many are left, as safe HTML.
const cutList = (xs, max = 10) => (xs.length > max ? t("{list} and {n} more", { list: xs.slice(0, max), n: xs.length - max }) : list(xs));
const severity = (c) => (c == null ? "none" : c >= 9 ? "critical" : c >= 7 ? "high" : c >= 4 ? "medium" : "low");
const SEVERITY = { critical: m("Critical"), high: m("High"), medium: m("Medium"), low: m("Low"), none: m("No data") };
const EXPOSURE = { internet: m("Internet"), internal: m("Internal"), unknown: m("Not confirmed") };
const STATE = { mitigated: m("Mitigated"), not_applicable: m("Not applicable"), accepted: m("Risk accepted") };
const IMPORTANCE = { high: m("High"), medium: m("Medium"), low: m("Low") };

// --- the server ---
const TOKEN_KEY = "sugaar-token";
// Sugaar was replaced by another version while this tab was open: this page no longer understands it.
let stale = false;
const reload = () => { location.reload(); return new Promise(() => {}); }; // whoever was waiting does not go on
async function ask(path, body) {
  const r = await fetch(path, { headers: { "X-Sugaar": localStorage.getItem(TOKEN_KEY) || "", ...(body && { "Content-Type": "application/json" }) }, ...(body && { method: "POST", body: JSON.stringify(body) }) }).catch(() => { throw new Error(txt("Sugaar is not responding. Check that it is still open and try again.")); });
  stale ||= r.headers.get("X-Sugaar-Page") !== $("meta[name=page]").content;
  const d = await r.json().catch(() => { throw new Error(txt("The answer was cut short. Reload the page and try again.")); });
  if (r.status === 401 && stale) return reload();
  if (r.status === 401) { signInPage(false); throw new Error(say(d.error)); }
  if (!r.ok) throw Object.assign(new Error(d.error ? say(d.error) : txt("It could not be completed.")), { confirm: d.confirm });
  return d;
}
async function start(path, body) {
  try { S.task = await ask(path, body); poll(); } catch (e) { notify(e.message); }
}
// What was saved is on screen, and it is said so.
function show(state, text) { S = state; paint(); notify(text); }
// The first click asks, the second one does it.
const sure = (b, question) => { if (b.dataset.sure) return true; b.dataset.sure = 1; b.textContent = question; return false; };
let sending = false; // one at a time: clicking many times in a row does not repeat the request
async function submit(path, body, ready) {
  if (sending) return false;
  sending = true;
  try { show(await ask(path, body), ready); return true; } catch (e) { notify(e.message); return false; } finally { sending = false; }
}
function notify(text) {
  const a = $("#notice");
  a.textContent = text; a.hidden = false;
  clearTimeout(notify.timer); notify.timer = setTimeout(() => (a.hidden = true), 5000);
}
function saveFile(name, kind, ...texts) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob(texts, { type: kind }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
async function readText(a) {
  if (a.size > 3e6) throw new Error(txt("The file is too large: the limit is 3 MB."));
  const bytes = await a.arrayBuffer().catch(() => { throw new Error(txt("The file could not be read: it may have been moved, deleted or changed. Nothing was saved. Choose it again.")); });
  // Excel on Windows sometimes saves in its own encoding and not in UTF-8.
  try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch { return new TextDecoder("windows-1252").decode(bytes); }
}

// --- hosts and products ---
// Grouped once for each state: searching the whole list for each row is noticeable with many hosts.
let index = {};
function grouped(what, xs, key) {
  if (index.S !== S) index = { S };
  if (!index[what]) { index[what] = new Map(); for (const x of xs()) { const k = key(x), g = index[what].get(k); if (g) g.push(x); else index[what].set(k, [x]); } }
  return (k) => index[what].get(k) || [];
}
const rowKey = (x) => [x.product, x.version, x.component, x.label ?? x.environment].join("\n");
const productsOf = (host) => grouped("hosts", () => S.inventory, (i) => i.host)(host);
const machineOf = (host) => grouped("machines", () => S.machines, (x) => x.host)(host)[0];
const supportOf = (i) => grouped("support", () => S.support, rowKey)(rowKey(i));
const expiringSoon = (s) => !s.expired && s.days != null && s.days <= 90;
const upgrade = (s) => (s.expired && s.upgrade && !s.base ? `<small>${t("Move to {version}", { version: s.upgrade })}</small>` : "");
const supportText = (s) => (s.expired ? (s.until ? t("No support since {date}", { date: date(s.until) }) : t("No support")) : s.until ? t("Until {date}", { date: date(s.until) }) : t("Supported"));
// Products chosen from the lists are saved as "a:vendor:name"; those typed by hand, as "unlisted:Name".
const displayName = (p) => S?.names?.[p] ?? (p || "").replace(/^unlisted:/, "").replace(/^[aohf]:([^:]+):/, "$1 ");
const unlisted = (p) => p.startsWith("unlisted:");
const productAt = (i) => txt("{product} on {host}", { product: displayName(i.product), host: i.component });
const assessable = () => S.inventory.filter((i) => !S.systems.includes(i.product) && !unlisted(i.product));
// A zero only counts if it was really assessed.
const noVulns = (i) => (i.strange || unlisted(i.product) || i.version === "?" || disabled("nvd") ? `<span class="nw">${t("Not assessed")}</span>` : S.sources.nvd.time ? "0" : "—");
function newOf(i) {
  const s = supportOf(i).find((x) => !x.base);
  return s && !s.expired && s.latest.startsWith(s.cycle) && !S.systems.includes(i.product) && compare(s.latest, i.version) > 0 && !i.version.startsWith(s.latest) ? `<small>${t("{version} is available", { version: s.latest })}</small>` : "";
}
const compare = (a, b) => a.localeCompare(b, locale, { numeric: true });
const uniques = (hs) => new Set(hs.map((h) => h.cve)).size;
const vulnCount = (n) => t("{n} vulnerability|{n} vulnerabilities", { n });
// The built-in environments are saved in English and shown translated. The environment belongs to the
// host. If it has none, the one shared by all its products counts.
const BUILT_IN = [m("Home"), m("Office"), m("Production"), m("Staging"), m("Test"), m("Development")];
const environmentName = (x) => (BUILT_IN.includes(x) ? txt(x) : say(x));
// Whoever writes «Hogar» means the built-in «Home»: without this there would be two that look the same.
const environmentId = (x) => { const s = x.trim().toLowerCase(); return BUILT_IN.find((y) => txt(y).toLowerCase() === s) || x; };
const environmentOf = (machine) => { if (machine?.card.environment) return machine.card.environment; const xs = new Set(productsOf(machine?.host).map((i) => i.label)); return xs.size === 1 ? [...xs][0] : ""; };
const environments = () => [...new Set(S.inventory.map((i) => i.label).filter(Boolean))].sort((a, b) => environmentName(a).localeCompare(environmentName(b), locale));
const agentOf = (host) => grouped("agents", () => S.agents.list, (a) => a.host)(host)[0];
const invitationOf = (e) => S.agents.invitations.find((i) => i.host === e);
const expired = (i) => i.expires * 1000 <= Date.now();
const hostNames = () => S.machines.map((x) => x.host);
const hostLink = (e, text = e) => `<a href="${href("hosts", { host: e })}">${esc(text)}</a>`;
const isWindows = (l) => l.distro.startsWith("windows");
const system = (l) => esc(l.name || `${{ ubuntu: "Ubuntu", debian: "Debian" }[l.distro] || l.distro} ${l.version}`);
const macOf = (host) => { const i = productsOf(host).find((x) => x.product === "macos"); return i ? "macOS " + esc(i.version) : ""; };
// The Swedish format is year-month-day.
const inDays = (n) => { const d = new Date(S.today + "T12:00"); d.setDate(d.getDate() + n); return d.toLocaleDateString("sv"); };
const inMonths = (n) => { const d = new Date(S.today + "T12:00"); d.setMonth(d.getMonth() + n); return d.toLocaleDateString("sv"); };
