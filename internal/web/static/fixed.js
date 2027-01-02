"use strict";
// What was fixed, on each host and on all of them, and how often each one reports.
let past = {};
// What is being shown. While it arrives, what was known of the same host stays.
function fixedOf(host) {
  if (past.S !== S || past.host !== host) {
    const now = (past = { S, host, data: past.host === host ? past.data : null });
    ask(`${reading("fixed")}?${new URLSearchParams({ host })}`).then((x) => { now.data = x; }, (e) => { now.data ??= { groups: [], total: 0, month: 0 }; notify(e.message); }).then(() => {
      if (past !== now) return;
      const { s, q } = path();
      if (host ? s === "hosts" && q.host === host : s === "changes") { if (busy()) painted = null; else paint(true); }
    });
  }
  return past.data;
}
const fixedState = (g) => (g.waiting ? `<span class="et">${t("To be confirmed")}</span><small>${t("The patch list of its new system is missing.")}</small>`
  : g.back ? `<span class="et warn">${t("It is back")}</span><small>${t("Seen again on {date}", { date: date(g.back) })}</small>`
    : g.by_hand ? `${t("Fixed")}<small>${t("The version was typed by hand")}</small>` : `${t("Fixed")}<small>${t("Checked with its report")}</small>`);
function fixedPanel(host = "") {
  const x = fixedOf(host);
  if (!x) return `<section class="panel"><h2>${t("What was fixed")}</h2><p class="empty" role="status">${t("Loading…")}</p></section>`;
  const row = (g) => [`<span class="nw">${moment(g.time)}</span>`, ...(host ? [] : [machineOf(g.host) ? hostLink(g.host) : esc(g.host)]),
    `<b>${esc(displayName(g.product))}</b>${g.place !== g.host ? `<small>${esc(g.place)}</small>` : ""}<small>${g.new === g.old ? esc(g.old) : g.new ? t("from {old} to {new}", { old: g.old, new: g.new }) : t("{version}, uninstalled", { version: g.old })}</small>`,
    `${P(g.priority)} ${vulnCount(g.n)}${g.kev ? ` <span class="et warn">${t("{n} already exploited|{n} already exploited", { n: g.kev })}</span>` : ""}<details><summary>${t("Which ones")}</summary><p>${g.cves.map(cveButton).join(" · ")}${g.n > g.cves.length ? ` · ${t("and {n} more", { n: g.n - g.cves.length })}` : ""}</p></details>`, fixedState(g)];
  return `<section class="panel"><h2>${t("What was fixed")}</h2><p class="sub">${x.total ? `${host ? t("{n} vulnerability in total, {month} in the last 30 days.|{n} vulnerabilities in total, {month} in the last 30 days.", { n: x.total, month: num(x.month) }) : t("{n} fixed in total, {month} in the last 30 days. Each host counts on its own.|{n} fixed in total, {month} in the last 30 days. Each host counts on its own.", { n: x.total, month: num(x.month) })} ` : ""}${t("Sugaar compares each host before and after every report. Only what stopped affecting it because something changed on the host is here.")}</p>
${x.groups.length ? `${table([t("Date"), ...(host ? [] : [t("Host")]), t("What changed"), t("Vulnerabilities"), t("State")], x.groups.map(row))}${x.more ? `<p class="sub">${t("Only the latest ones are shown. The export has all of them.")}</p>` : ""}<div class="toolbar"><button data-fixed="${esc(host)}">${t("Export CSV")}</button></div>` : `<p>${t("Nothing yet. It starts to fill up with the first update that is reported.")}</p>`}</section>`;
}
async function exportFixed(host) {
  if (exporting) return;
  exporting = true;
  const parts = [];
  try {
    for (let page = 1, pages = 1, stamp; page <= pages; page++) {
      const x = await ask(`/api/fixed/export?${new URLSearchParams({ host, page })}`);
      if (!x.total) return notify(txt("There is nothing to export."));
      if (stamp && stamp !== x.stamp) throw new Error(txt("The data changed during the export. Nothing was saved: try again."));
      ({ pages, stamp } = x);
      const text = sheet(x.rows.map((r) => ({ ...r, product: displayName(r.product) })));
      parts.push(page === 1 ? text : text.slice(text.indexOf("\r\n") + 2));
    }
    saveFile(`sugaar-fixed-${S.today}.csv`, "text/csv", parts.join("\r\n"));
  } catch (e) { notify(e.message); } finally { exporting = false; }
}

// --- how often ---
const paceOf = (a) => (a.local ? S.settings.reports : (a.listens && a.every) || (a.listens ? S.settings.reports : 360));
const everyText = (n) => (n < 60 ? txt("every minute|every {n} minutes", { n }) : txt("every hour|every {n} hours", { n: n / 60 }));
// Four missed in a row. One that reports every few minutes may just be restarting.
const silence = (a) => Math.max(60, 4 * paceOf(a)) / 60;
function nextReport(a) {
  if (a.local || !a.seen || !S.agents.port) return "";
  if (a.asked) return t("Asked for: it arrives within five minutes, if the host is on");
  const from = new Date(a.seen).getTime() + paceOf(a) * 6e4, until = from + paceOf(a) * 12e3;
  return until < Date.now() ? "" : t("Next: around {time}", { time: moment(from) });
}
const askButton = (a) => (a.local || !a.listens || !S.agents.port ? "" : `<button data-ask="${esc(a.host)}"${a.asked ? " disabled" : ""}>${a.asked ? t("Report asked for") : t("Ask for a report")}</button>`);
function reportsPanel(host) {
  const a = agentOf(host);
  if (!a) return "";
  const last = a.seen ? t("Last: {date}", { date: moment(a.seen) }) : t("It has not reported yet"), next = nextReport(a);
  const body = a.local ? settingRow(t("How often it is checked"), scheduleText("review"), t("Change"), "review", [last, S.settings.next_review ? t("Next: {date}", { date: moment(S.settings.next_review) }) : ""].filter(Boolean).join(" · "))
      + `<div class="toolbar"><button data-add="present">${t("Check now")}</button></div>`
    : !a.listens ? `<p>${last}</p><p class="sub">${t("It reports every six or seven hours. Its agent is from an earlier version: after updating it, you can choose how often and ask for a report.")}</p>`
      : settingRow(t("How often it reports"), a.every ? esc(everyText(a.every)) : t("Like the others: {every}", { every: everyText(S.settings.reports) }), t("Change"), `pace-${esc(host)}`, [last, next].filter(Boolean).join(" · "))
        + (S.agents.port ? `<div class="toolbar">${askButton(a)}</div>` : `<p class="sub">${t("Reports are paused: the port is closed and the data of the hosts is not updated.")}</p>`);
  return `<section class="panel"><h2>${t("Reports")}</h2>${body}</section>`;
}
const PACE_HELP = () => `<p class="sub">${t("It is how long a change on the host takes to be seen here: a patch, a new program. New vulnerabilities do not wait for it: they are compared with the last report as soon as the lists are updated.")}</p>`;
function editPace(host) {
  const a = agentOf(host);
  edit("agents/pace", null, t("How often {host} reports", { host }), option("every", t("Report"), [["0", txt("Like the others: {every}", { every: everyText(S.settings.reports) })], ...S.settings.paces.map((n) => [String(n), everyText(n)])], String(a.every)) + PACE_HELP(),
    (f) => ({ host, every: Number(f.every) }));
}
