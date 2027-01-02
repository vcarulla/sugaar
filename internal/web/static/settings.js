"use strict";
// What each person chose, what the installation chose, and the add-ons.
const weekday = (d) => new Date(Date.UTC(2023, 0, 1 + d)).toLocaleDateString(locale, { weekday: "long", timeZone: "UTC" });
const WEEK = [1, 2, 3, 4, 5, 6, 0];
const automaticText = (which) => (which === "updates" ? txt("Automatic: every two hours") : txt("Like the others: {every}", { every: everyText(S.settings.reports) }));
function scheduleText(which) {
  const x = S.settings[which], times = x.times.join(", ");
  if (x.mode === "auto") return esc(automaticText(which));
  if (x.mode === "hours") return t("Every hour|Every {n} hours", { n: x.every });
  if (x.mode === "week") return t("{days} at {times}", { days: WEEK.filter((d) => x.week.includes(d)).map(weekday), times });
  if (x.mode === "days") return t("Every day at {times}|Every {n} days at {times}", { n: x.every, times });
  return t("Only when you ask");
}
const NEWS = { none: m("Never tell me"), important: m("Only big changes and security fixes"), all: m("Tell me about all of them") };
const rowsText = (n) => (n ? num(n) : txt("All"));
const minutes = (n) => (n < 60 ? txt("{n} minute|{n} minutes", { n }) : txt("{n} hour|{n} hours", { n: n / 60 }));
const months = (n) => txt("{n} month|{n} months", { n });
const megabytes = (n) => t("{n} MB", { n: num(Math.max(0.1, Math.round(n / 1e5) / 10)) });
// Products count with the environment of their host, as in the filters.
const inUse = (x) => [t("{n} host|{n} hosts", { n: grouped("machines by environment", () => S.machines, environmentOf)(x).length }), t("{n} product|{n} products", { n: grouped("products by environment", () => S.inventory, (i) => i.label)(x).length })].join(" · ");
const settingRow = (title, value, action, id, help = "") => `<div class="setting"><div><b>${title}</b><span>${value}</span>${help && `<small>${help}</small>`}</div>${id ? `<button data-setting="${id}" aria-label="${title}: ${action}">${action}</button>` : action}</div>`;
const THEMES = { auto: m("Same as the system"), light: m("Light"), dark: m("Dark") };
VIEWS.account = () => {
  const v = S.view, change = t("Change");
  return `<h1>${t("User settings")}</h1><p class="sub">${t("Only for {user}: they do not change anything for the others.", { user: S.user })}</p>
<section class="panel">${settingRow(t("Language"), S.language ? esc(languages.find((l) => l.code === S.language)?.name || S.language) : t("Same as the browser"), change, "language")}
${settingRow(t("Appearance"), `${labelText(THEMES, v.theme)}. ${v.picture ? t("With the landscape behind.") : t("With a plain background.")}`, change, "look")}
${settingRow(t("Password"), t("Your other sessions are closed when you change it."), change, "password")}
${settingRow(t("How much to show"), t("Summary: {summary}. Vulnerabilities per page: {findings}. Other lists: {tables}. Chart: {period}.", { summary: rowsText(v.summary), findings: rowsText(v.findings), tables: rowsText(v.tables), period: labelText(PERIODS, v.period) }), change, "view")}</section>`;
}
VIEWS.settings = () => {
  const s = S.settings, change = t("Change");
  const next = (x) => (x ? t("Next: {date}", { date: moment(x) }) : "");
  const names = [...s.environments, ...Object.keys(s.used).filter((x) => !s.environments.includes(x)).sort((a, b) => a.localeCompare(b, locale))];
  // Only what has something to act on is offered.
  return `<h1>${t("Sugaar settings")}</h1><p class="sub">${t("They apply to the whole installation, and each change is recorded in the log.")}</p>
<section class="panel"><h2>${t("General")}</h2>
${s.paused ? `<p class="note">${t("Sugaar was opened with <code>--no-update</code>: nothing runs on its own until it is opened without it.")}</p>` : ""}
${settingRow(t("Sources"), downloads() ? t("Which lists are used, copies of your own and your notices.") : t("All the public lists are turned off: there is nothing to update."), `<a class="button" href="#sources">${t("Open")}</a>`)}
${downloads() ? settingRow(t("Update the public lists"), scheduleText("updates"), change, "updates", [s.last_update > 0 ? t("Last: {date}", { date: whenAt(s.last_update) }) : "", next(s.next_update)].filter(Boolean).join(" · ")) : ""}
${S.agents.list.length ? settingRow(t("Check the hosts"), esc(everyText(s.reports)), change, "reports", t("This computer and the connected ones. Each can have its own, on its page.")) : ""}
${s.startup === null ? "" : settingRow(t("Open when this computer starts"), s.startup ? t("Yes, when you sign in to the computer.") : t("No"), s.startup ? t("Turn off") : t("Turn on"), "startup", t("It opens without showing the browser, to update the lists and receive reports."))}
${settingRow(t("Sign out without use"), t("After {time}", { time: minutes(s.idle) }), change, "use")}
${settingRow(t("Expiry proposed for decisions"), esc(months(s.expiry)), change, "use")}
${settingRow(t("New versions of Sugaar"), labelText(NEWS, s.news), change, "news", s.updates.mode !== "manual" ? t("Once a day it asks GitHub which one is the last. Nothing is installed until you ask.") : t("It is not looked for, because the public lists are only updated when you ask."))}</section>
<section class="panel"><h2>${t("Environments")}</h2><p class="sub">${t("They are offered in this order when choosing one. Renaming one changes it on all its hosts and products.")}</p>
${names.length ? table([t("Name"), t("In use"), ""], names.map((x) => {
    const i = s.environments.indexOf(x), u = s.used[x], name = environmentName(x), b = (action, text, extra = "") => `<button data-env="${action}" data-name="${esc(x)}" aria-label="${esc(name)}: ${text}"${extra}>${action === "up" ? "↑" : action === "down" ? "↓" : text}</button>`;
    return [`<b>${typed(name)}</b>${i < 0 ? `<small>${t("Written by hand: it is not in the list")}</small>` : ""}`, u ? inUse(x) : t("No"),
      `<div class="footer">${i < 0 ? b("add", t("Add to the list")) : b("up", t("Move up"), i ? "" : " disabled") + b("down", t("Move down"), i < s.environments.length - 1 ? "" : " disabled") + b("rename", t("Rename"))}${b("remove", t("Remove"))}</div>`];
  }), Infinity) : ""}
<div class="toolbar"><button data-env="new">${t("Add an environment")}</button></div></section>
${ADDONS.panels()}
<section class="panel"><h2>${t("Data")}</h2><dl><dt>${t("Folder")}</dt><dd><code>${esc(s.folder)}</code></dd><dt>${t("Your data")}</dt><dd>${megabytes(s.own_size)}</dd><dt>${t("Public lists")}</dt><dd>${megabytes(s.lists_size)}</dd></dl>
<p class="sub">${t("Everything is encrypted. To save a copy, close Sugaar and copy the whole folder. The copy cannot be opened without the key, which is kept separately: <code>sugaar key show</code> shows it.")}</p></section>`;
}
function editSchedule(which) {
  const x = S.settings[which], title = which === "updates" ? t("Update the public lists") : t("Check this computer"), least = which === "updates" ? 2 : 1;
  const time = (v) => `<div class="time"><input type="time" name="times" required value="${esc(v)}" aria-label="${t("Time")}"><button type="button" data-less aria-label="${t("Remove this time")}">×</button></div>`;
  edit("settings", null, title, option("mode", t("When"), [["auto", automaticText(which)], ["hours", txt("Every so many hours")], ["week", txt("On some days of the week")], ["days", txt("Every so many days")], ["manual", txt("Only when I ask")]], x.mode)
    + `<fieldset data-for="hours">${field("hours", t("Hours between one time and the next"), x.mode === "hours" ? x.every : 6, `type="number" required min="${least}" max="24" step="1"`)}</fieldset>
<fieldset data-for="week"><legend>${t("Days")}</legend><div class="week">${WEEK.map((d) => `<label class="checkbox"><input type="checkbox" name="week" value="${d}"${x.week.includes(d) ? " checked" : ""}>${esc(weekday(d))}</label>`).join("")}</div></fieldset>
<fieldset data-for="days">${field("days", t("Days between one time and the next"), x.mode === "days" ? x.every : 1, 'type="number" required min="1" max="30" step="1"', t("1 is every day."))}</fieldset>
<fieldset data-for="week days"><legend>${t("At what time")}</legend><div id="e-times">${(x.times.length ? x.times : ["09:00"]).map(time).join("")}</div><button type="button" class="link" id="e-more">${t("Add another time")}</button></fieldset>
<p class="sub" id="e-about"></p>`,
    () => {
      const mode = $("#e-mode").value, f = new FormData($("#editor form"));
      return { [which]: { mode, every: Number(f.get(mode) || 0), week: f.getAll("week").map(Number), times: f.getAll("times") } };
    });
  const e = $("#editor"), times = $("#e-times");
  const view = () => {
    const mode = $("#e-mode").value;
    for (const f of e.querySelectorAll("[data-for]")) f.hidden = f.disabled = !f.dataset.for.split(" ").includes(mode);
    $("#e-about").textContent = mode === "manual" ? (which === "updates" ? txt("New vulnerabilities do not appear until you press «Check all the lists now» in Sources.") : txt("What you install or update does not appear until you press «Check now» in Hosts.")) : mode === "week" || mode === "days" ? txt("With the clock of this computer. If Sugaar is closed at that time, it is done once when you open it.") : txt("While Sugaar is open.");
    for (const b of times.querySelectorAll("[data-less]")) b.hidden = times.children.length < 2;
    $("#e-more").hidden = times.children.length >= 6;
  };
  $("#e-mode").onchange = view;
  $("#e-more").onclick = () => { times.insertAdjacentHTML("beforeend", time("")); view(); times.lastElementChild.firstElementChild.focus(); };
  times.onclick = (ev) => { const b = ev.target.closest("[data-less]"); if (b) { b.parentElement.remove(); view(); } };
  view();
}
const SETTINGS = {
  language: () => editLanguage(),
  languages: () => manageLanguages(),
  password: () => changePassword(),
  startup: () => submit("/api/settings/startup", { on: !S.settings.startup }, txt("Saved.")),
  updates: () => editSchedule("updates"),
  review: () => editSchedule("review"),
  view() {
    const v = S.view, rows = S.settings.row_choices.map((n) => [String(n), rowsText(n)]);
    edit("settings/view", null, t("How much to show"), option("summary", t("Rows in each list of the summary"), rows, String(v.summary)) + option("findings", t("Vulnerabilities per page"), rows, String(v.findings))
      + option("tables", t("Rows in the other lists"), rows, String(v.tables)) + option("period", t("Chart of changes"), Object.keys(PERIODS).map((k) => [k, labelText(PERIODS, k)]), v.period)
      + `<p class="sub">${t("What does not fit is not lost: there is a button to see more. With thousands of vulnerabilities, showing all of them can make the page slow: there are at most 10,000 per page.")}</p>`,
      (f) => { expanded = {}; return { ...S.view, summary: Number(f.summary), findings: Number(f.findings), tables: Number(f.tables), period: f.period }; });
  },
  look() {
    const v = S.view;
    edit("settings/view", null, t("Appearance"), option("theme", t("Colors"), Object.keys(THEMES).map((k) => [k, labelText(THEMES, k)]), v.theme)
      + option("picture", t("Background"), [["1", txt("Landscape")], ["", txt("Plain")]], v.picture ? "1" : ""), (f) => ({ ...S.view, theme: f.theme, picture: !!f.picture }));
  },
  news() {
    edit("settings", null, t("New versions of Sugaar"), option("news", t("When to tell you"), Object.keys(NEWS).map((k) => [k, labelText(NEWS, k)]), S.settings.news)
      + `<p class="sub">${t("With «Never tell me», GitHub is not asked either.")}</p>`, (f) => ({ news: f.news }));
  },
  reports() {
    edit("settings", null, t("Check the hosts"), option("reports", t("How often"), S.settings.paces.map((n) => [String(n), everyText(n)]), String(S.settings.reports)) + PACE_HELP(), (f) => ({ reports: Number(f.reports) }));
  },
  use() {
    const s = S.settings;
    edit("settings", null, t("Use"), option("idle", t("Sign out without use after"), s.idle_choices.map((n) => [String(n), minutes(n)]), String(s.idle)) + `<p class="sub">${t("In any case, you have to sign in again after 12 hours.")}</p>`
      + option("expiry", t("Expiry proposed for decisions"), s.expiry_choices.map((n) => [String(n), months(n)]), String(s.expiry)) + `<p class="sub">${t("It is only the suggested date: it can be changed in each decision. The ones already recorded stay the same.")}</p>`,
      (f) => ({ idle: Number(f.idle), expiry: Number(f.expiry) }));
  },
};

// --- add-ons ---
// Add-ons are optional: the script of each one is only loaded if it was added here.
const ADDONS = {
  parts: {}, asked: new Set(),
  data: (id) => S.addons.find((a) => a.id === id)?.data,
  add(id, part) { this.parts[id] = part; },
  load() {
    for (const { id, added } of S.addons) {
      if (!added || this.asked.has(id)) continue;
      this.asked.add(id);
      const x = document.createElement("script");
      x.src = `/addons/${encodeURIComponent(id)}.js`;
      x.onload = () => { if (S && path().s === "settings") paint(true); };
      x.onerror = () => { this.asked.delete(id); x.remove(); };
      document.head.append(x);
    }
  },
  act(name) {
    const [id, action, more] = name.split(":");
    if (id === "language") return this.language(action, more);
    if (id === "add") return submit("/api/addons", { action, id: more }, action === "add" ? txt("Add-on added.") : txt("Add-on removed."));
    return this.parts[id].actions[action](more);
  },
  async language(action, code) {
    if (!(await submit(`/api/languages/${action === "add" ? "include" : "remove"}`, { code }, action === "add" ? txt("Language added.") : txt("Language removed.")))) return;
    await reloadLanguage(); // the one in use may be the one that changed
    paint();
  },
  panels() {
    const xs = S.addons, s = S.settings, whole = (l) => l.translated >= l.total;
    const ls = [...languages.filter((l) => l.custom), ...s.languages].sort((a, b) => a.name.localeCompare(b.name, locale));
    return `<section class="panel"><h2>${t("Add-ons")}</h2><p class="sub">${t("Optional. They come with Sugaar, and nothing of one runs until you add it. They need no restart.")}</p>
${ls.map((l) => settingRow(esc(l.name), whole(l) ? t("Language") : t("Language: {n} of {total} text translated|Language: {n} of {total} texts translated", { n: l.translated, total: l.total }), l.custom ? t("Remove") : t("Add"), `language:${l.custom ? "remove" : "add"}:${esc(l.code)}`, l.custom ? t("Each person chooses theirs in User settings.") : "")).join("")}
${xs.map((a) => settingRow(esc(a.name), esc(a.what), a.added ? t("Remove") : t("Add"), `add:${a.added ? "remove" : "add"}:${esc(a.id)}`, a.added ? t("Removing it deletes everything it kept.") : "")).join("")}
${settingRow(t("Another language"), t("Translate it yourself, or add a file someone gave you."), t("Open"), "languages")}</section>
${xs.filter((a) => a.added && this.parts[a.id]).map((a) => `<section class="panel"><h2>${esc(a.name)}</h2>${this.parts[a.id].panel()}</section>`).join("")}`;
  },
};

// --- environments ---
const ENVIRONMENTS_PATH = "settings/environments";
async function environmentAction(b) {
  const { env: action, name } = b.dataset, s = S.settings, i = s.environments.indexOf(name), nameField = (v) => field("name", t("Name"), v, 'required maxlength="60"');
  if (action === "new") return edit(ENVIRONMENTS_PATH, null, t("Add an environment"), nameField(""), (f) => ({ action: "add", name: environmentId(f.name) }));
  if (action === "add") return submit(`/api/${ENVIRONMENTS_PATH}`, { action, name }, txt("Saved."));
  if (action === "rename") return edit(ENVIRONMENTS_PATH, null, t("Rename {name}", { name: environmentName(name) }), nameField(environmentName(name)), (f) => ({ action, name, to: environmentId(f.name) }));
  if (action === "remove") {
    const u = s.used[name];
    if (u) return edit(ENVIRONMENTS_PATH, null, t("Remove {name}", { name: environmentName(name) }), `<p class="note">${t("It is in use. Choose what its hosts and products will have instead.")}</p>` + option("to", t("Replace with"), [["", txt("No environment")], ...s.environments.filter((x) => x !== name).map((x) => [x, environmentName(x)])], ""), (f) => ({ action, name, to: f.to, replace: true }));
    if (!sure(b, txt("Click again to remove"))) return;
    return submit(`/api/${ENVIRONMENTS_PATH}`, { action, name }, txt("Deleted."));
  }
  const order = [...s.environments], j = i + (action === "up" ? -1 : 1);
  [order[i], order[j]] = [order[j], order[i]];
  if (await submit(`/api/${ENVIRONMENTS_PATH}`, { action: "order", order }, txt("Saved."))) [...document.querySelectorAll(`[data-env="${action}"]`)].find((x) => x.dataset.name === name)?.focus();
}
