"use strict";
// The first section, the changes from day to day and the log.
const releasePage = (v) => `<a href="${HOME}/releases/tag/v${esc(v)}" target="_blank" rel="noreferrer">${t("What changed and how to get it")}</a>`;
const newsNote = () => (S.newer ? `<p class="note"><b>${t("Sugaar {version} is available.", { version: S.newer.version })}</b> ${S.newer.security ? t("It fixes security problems.") : ""} ${releasePage(S.newer.version)} <button class="link" data-dismiss="${esc(S.newer.version)}">${t("Do not show again")}</button></p>` : "");
VIEWS.about = () => {
  const link = (path, text) => `<a href="${HOME}${path}" target="_blank" rel="noreferrer">${text}</a>`;
  return `<h1>${t("About Sugaar")}</h1><p class="sub">${t("System for Unified Gathering and Analysis of Asset Risks")}</p>${newsNote()}
<section class="panel"><dl><dt>${t("Version")}</dt><dd>${esc(PROGRAM.version)}</dd>${PROGRAM.build ? `<dt>${t("Build")}</dt><dd><code>${esc(PROGRAM.build)}</code></dd>` : ""}<dt>${t("License")}</dt><dd>${link("/blob/main/LICENSE", "AGPL-3.0")}</dd><dt>${t("Author")}</dt><dd>Victor Carulla</dd></dl>
<p class="sub">${t("It decides with fixed rules, without artificial intelligence, and your inventory does not leave this computer.")}</p></section>
<section class="panel"><h2>${t("More")}</h2><ul><li>${link("", t("The project on GitHub"))}</li><li>${link("/releases", t("All the versions"))}</li><li>${link("/blob/main/docs/paper/paper.pdf", t("Technical report: how it decides"))}</li><li>${link("/issues/new/choose", t("Tell us about a problem or an idea"))}</li></ul></section>`;
};
VIEWS.summary = () => {
  if (!S.inventory.length) return `<h1>${t("Which hosts do you want to watch?")}</h1><p class="sub">${t("Sugaar compares what you have installed with the published vulnerabilities and tells you what to patch first. You can start with one and add more later.")}</p>${hostOptions()}`;
  if (!S.sources.nvd.time && !disabled("nvd")) return `<h1>${t("Nothing can be assessed yet")}</h1><p class="sub">${t("All the vulnerabilities published in the world have to be downloaded for the first time. With a good connection it takes a few minutes. Until it finishes, seeing nothing here does not mean there is nothing.")}</p>${S.task.active ? "" : noInternet() ? `<p class="note">${t("<b>There is no internet connection.</b> What you added is saved. {retry}", { retry: S.settings.updates.mode === "auto" && !S.settings.paused ? t("Sugaar tries again every 15 minutes while it is open, or when you press the button.") : t("Press the button to try again.") })}</p><button data-update>${t("Try now")}</button>` : `<p class="note">${t("The download is not running.")}</p><button class="primary" data-update>${t("Download the data")}</button>`}`;
  const { urgent, kev, reopened, priority: n, total: all } = S.counts;
  const exposed = S.inventory.filter((i) => i.exposure === "internet");
  const title = !all ? t("There are no known vulnerabilities pending") : urgent ? t("{n} vulnerability needs attention in the coming weeks|{n} vulnerabilities need attention in the coming weeks", { n: urgent }) : t("There is nothing urgent");
  const affected = new Set(S.groups.filter((g) => g.kind === "product").map((g) => g.product)).size, restart = S.machines.filter((x) => x.places.some((l) => l.reboot)), total = new Set(assessable().map((i) => i.product)).size;
  const sup = S.support.filter((s) => s.expired || expiringSoon(s));
  return `<h1>${title}</h1>
<p class="sub">${t("{n} known vulnerability: {in_products} in {affected} of {total} products and {in_packages} in system packages.|{n} known vulnerabilities: {in_products} in {affected} of {total} products and {in_packages} in system packages.", { n: all, in_products: S.counts.products, affected, total, in_packages: S.counts.packages })} ${kev ? t("{n} is already being exploited (KEV).|{n} are already being exploited (KEV).", { n: kev }) : t("None is listed as already exploited (KEV).")} ${exposed.length ? t("Exposed to the internet: {list}.", { list: raw(cutList([...new Set(exposed.map((i) => displayName(i.product)))])) }) : t("Nothing is listed as exposed to the internet.")}</p>
${newsNote()}
${reopened ? `<p class="note"><b>${t("{n} vulnerability you had already decided on is back.|{n} vulnerabilities you had already decided on are back.", { n: reopened })}</b> ${t("The decision expired or the situation changed.")} <a href="${href("vulnerabilities", { reopened: 1 })}">${t("Review")}</a></p>` : ""}
${S.suspicions.length ? `<p class="note"><b>${t("{n} notice about your hosts.|{n} notices about your hosts.", { n: S.suspicions.length })}</b> ${t("There is something unusual in what they report.")} <a href="#hosts">${t("Review")}</a></p>` : ""}
${restart.length ? `<p class="note">${t("A restart is needed to finish applying updates: {list}.", { list: raw(cutList(restart.map((x) => raw(hostLink(x.host))))) })}</p>` : ""}
<div class="figures">${n.map((c, i) => `<a href="${href("vulnerabilities", { p: i + 1 })}">${P(i + 1)}<b>${num(c)}</b><small>${esc(S.deadlines[i + 1])}</small></a>`).join("")}</div>
<div class="two"><section class="panel"><h2>${t("Probability of exploitation and severity")}</h2>
<p class="sub">${t("Each dot is a CVE; those that coincide are drawn once. Higher up, more likely to be exploited within 30 days. Further right, more severe.")}</p>
<div class="legend"><span><svg viewBox="0 0 12 12"><path d="M6 0l6 6-6 6-6-6z" fill="var(--high)"/></svg>${t("P1 to P3")}</span><span><svg viewBox="0 0 12 12"><circle cx="6" cy="6" r="5" fill="var(--p4)"/></svg>P4</span><span><svg viewBox="0 0 12 12"><circle cx="6" cy="6" r="5" fill="var(--p5)"/></svg>P5</span></div>
<svg id="cloud" role="img" aria-label="${t("CVE scatter plot by CVSS and EPSS. The same data is in the Vulnerabilities table.")}"></svg></section>
<section class="panel"><h2>${t("What to update")}</h2><ol class="plan">${inChunks("plan", S.groups.map((g) => `<li>${P(g.priority)}<span class="what">${esc(displayName(g.product))} ${esc(g.version)}</span><span>${target(g)}</span>
<small>${esc(g.where.join(", "))} · ${label(EXPOSURE, g.exposure)}</small><small>${t("Max. CVSS {cvss} · Max. EPSS {epss}", { cvss: score(g.cvss), epss: pct(g.epss) })}${g.kev.length ? ` · <span class="et warn">KEV: ${num(g.kev.length)}</span>` : ""}</small>
<span><a href="${g.kind === "packages" ? href("vulnerabilities", { place: g.place, kind: "pkg" }) : href("vulnerabilities", { product: g.product })}">${t("See {n} vulnerability|See {n} vulnerabilities", { n: g.cves })}</a></span></li>`), rowsOf("summary")) || `<li><span>${t("Nothing pending.")}</span></li>`}</ol></section></div>
<section class="panel"><h2>${t("End of support")}</h2>${sup.length ? `<p class="sub">${t("What has no support no longer receives patches, even if it shows no vulnerabilities today.")}</p>${table([t("What"), t("Where"), t("Support")], sup.map((s) => [s.base ? `${esc(s.base)}<small>${t("system inside the {name} container", { name: displayName(s.product) })}</small>` : `${esc(displayName(s.product))} ${esc(s.version)}`, esc(s.component), `<span class="et${s.expired ? " warn" : ""}">${supportText(s)}</span>${upgrade(s)}`]))}` : `<p class="sub">${t("Nothing has expired or expires within the next 90 days, among the products with a published date.")}</p>`}</section>
<section class="panel"><h2>${t("What this result does not cover")}</h2>${bounds()}</section>`;
};
VIEWS.changes = () => {
  const { days, changes } = S.history;
  const WHY = { fixed: m("Fixed: a host was updated"), decided: m("You decided on them"), lists: m("The public lists changed: the same version is no longer affected"), gone: m("The host or the product is no longer in the inventory") };
  const group = (title, f) => {
    const cs = changes.filter(f), g = {};
    for (const c of cs) (g[`${displayName(c.product)} ${c.version}`] ??= []).push(c);
    const why = cs.some((c) => c.why) ? `<ul>${Object.keys(WHY).map((k) => [k, cs.filter((c) => c.why === k).length]).filter(([, n]) => n).map(([k, n]) => `<li>${label(WHY, k)}: <b>${num(n)}</b></li>`).join("")}</ul>` : "";
    return `<section class="panel"><h2>${title}: ${num(cs.length)}</h2>${why}${Object.entries(g).map(([k, v]) => `<h3>${esc(k)} (${num(v.length)})</h3><p>${v.slice(0, 12).map((c) => `${P(c.now || c.before)} ${cveButton(c.cve)}`).join(" · ")}${v.length > 12 ? ` · ${t("and {n} more", { n: v.length - 12 })}` : ""}</p>`).join("") || `<p class="sub">${t("None.")}</p>`}</section>`;
  };
  const prev = days.at(-2)?.day, last = days.at(-1)?.day;
  return `<h1>${t("Changes")}</h1><p class="sub">${prev ? t("Comparison between {from} and {until}. A snapshot is saved each day the data is updated.", { from: date(prev), until: date(last) }) : t("The data has to be updated on two different days to compare.")}</p>
${evolution(days)}
${fixedPanel()}
${prev ? group(t("New"), (c) => !c.before) + group(t("No longer present"), (c) => !c.now) + group(t("Changed priority"), (c) => c.before && c.now) : ""}
<section class="panel"><h2>${t("History")}</h2><p class="sub">${t("Vulnerabilities by priority on each date, not repeated by host.")}</p>${table([t("Date"), "P1", "P2", "P3", "P4", "P5", t("Total")], [...days].reverse().map((d) => [esc(date(d.day)), ...d.n.map(num), num(allOf(d))]))}</section>`;
};
VIEWS.log = () => {
  const { total, from } = S.log_total;
  return `<h1>${t("Log")}</h1><p class="sub">${t("Who did what.")} ${total > S.log.length ? t("Showing the last {shown} of {total} actions, since {date}.", { shown: S.log.length, total, date: date(from) }) : t("There is {n} action, since {date}.|There are {n} actions, since {date}.", { n: total, date: date(from) })} ${t("They are never deleted: all of them are saved, encrypted, in Sugaar's database.")}</p>
<div class="toolbar"><button data-log>${t("Export for an audit")}</button></div>${table([t("Date"), t("User"), t("Action"), t("Detail")], S.log.map((x) => [`<span class="nw">${moment(x.time)}</span>`, esc(who(x.user) || "—"), esc(x.action), typed(x.detail || "—")]))}`;
};
AFTER.changes = () => { curveObserver.disconnect(); for (const x of document.querySelectorAll(".curve")) curveObserver.observe(x); };
AFTER.summary = () => { cloudObserver.disconnect(); if ($("#cloud")) cloudObserver.observe($("#cloud")); };
const target = (g) => g.kind === "packages" ? Object.entries(g.actions).map(([a, ps]) => t("{action}: {packages}", { action: raw(label(ACTION, a)), packages: ps })).join(". ") : g.priority <= 3 ? t("{action} (solves what is urgent)", { action: raw(remedy(g)) }) : remedy(g);
function remedy(g) {
  // The latest published in its branch or, if the branch is no longer supported, in the one it is best to move to.
  const s = S.support.find((x) => x.product === g.product && x.version === g.version && !x.base), u = s && (s.expired ? s.upgrade : s.latest);
  if (g.raise_to) return u && compare(u, g.raise_to) > 0 ? t("Update to {version} or later; the latest is {latest}", { version: g.raise_to, latest: u }) : t("Update to {version} or later", { version: g.raise_to });
  if (g.later_than && u && compare(u, g.later_than) > 0 && compare(u, g.version) > 0) return t("Update to {version}", { version: u });
  if (g.later_than === g.version) return t("No fixed version published: watch it closely");
  if (g.later_than) return t("Update to a version later than {version}", { version: g.later_than });
  return t("No fixed version stated: check the vendor's notice");
}
function bounds() {
  const l = [], old = Date.now() / 1000 - 72 * 3600, f = S.sources;
  if (["kev", "epss", "nvd"].filter((k) => !disabled(k)).map((k) => f[k]).some((x) => !x.time || x.time < old)) l.push([t("Some data is out of date"), t("A source is missing or is more than 3 days old. In Sources you can check all the lists.")]);
  for (const k of disabledSources()) l.push([t("Source turned off: {name}", { name: SOURCES[k][0] }), t(SOURCES[k][3])]);
  for (const x of f.contradictions) l.push([t("The sources do not agree"), esc(x)]);
  if (S.cut.length) l.push([t("Too many vulnerabilities to keep"), t("{list}: only part of them is shown, the urgent ones first. Check what that host reports.", { list: S.cut })]);
  const unknown = S.inventory.filter((i) => i.version === "?");
  if (unknown.length) l.push([t("Not assessed: {total}", { total: unknown.length }), t("The exact version of these is not known: {list}.", { list: raw(cutList(unknown.map(productAt))) })]);
  const odd = S.inventory.filter((i) => i.strange);
  if (odd.length) l.push([t("Version not recognized: {total}", { total: odd.length }), t("{list}. It does not look like any published version.", { list: odd.map((i) => txt("{product} {version} on {host}", { product: displayName(i.product), version: i.version, host: i.component })) })]);
  const byHand = [...new Set(S.inventory.filter((i) => unlisted(i.product)).map((i) => displayName(i.product)))];
  if (byHand.length) l.push([t("Not in the lists: {total}", { total: byHand.length }), t("{list}. They were added by hand and are not assessed: you have to follow them some other way.", { list: byHand })]);
  if (S.no_coverage.length) l.push([t("No published vulnerabilities: {total}", { total: S.no_coverage.length }), t("{list}. It does not mean they are safe: nobody published a CVE under those names.", { list: raw(cutList(S.no_coverage.map(displayName))) })]);
  const limit = inDays(-60), stale = S.inventory.filter((i) => i.seen < limit).length;
  if (stale) l.push([t("Versions to confirm again: {total}", { total: stale }), t("They were seen more than 60 days ago.")]);
  const open = S.inventory.filter((i) => i.exposure === "unknown").length;
  if (open) l.push([t("Exposure not confirmed: {total}", { total: open }), t("They are treated as if they were on the internet.")]);
  const { unscored } = S.counts;
  if (unscored) l.push([t("No CVSS: {total}", { total: unscored }), t("Debian does not publish that figure. They are sorted only by KEV and EPSS, so a serious vulnerability may end up in P5.")]);
  if (S.no_list.length) l.push([t("Packages not assessed"), t("{list}: there is no list of patches for that version.", { list: S.no_list })]);
  if (S.nvd_only.length) l.push([t("Partial coverage"), t("{list}: CVEs that NVD did not analyze may be missing.", { list: S.nvd_only })]);
  l.push([t("Out of scope"), t("The Proxmox kernel, packages from other repositories, those inside Docker containers, apps from the Microsoft Store, programs that are not in the lists, and the configuration of services. For Ubuntu, Debian and Windows only vulnerabilities that already have a patch are shown.")]);
  return `<ul class="notices">${l.map(([a, b]) => `<li><b>${a}</b>${withCves(b)}</li>`).join("")}</ul>`;
}
function exportLog() {
  const { total, from: first } = S.log_total, limits = `type="date" min="${esc(first)}" max="${S.today}"`;
  dialog(t("Export the log"), `<p class="sub">${t("There is {n} action, since {date}.|There are {n} actions, since {date}.", { n: total, date: date(first) })} ${t("Without dates, all of them are exported.")}</p>
${field("from", t("From"), "", limits)}${field("until", t("Until"), "", limits)}${option("kind", t("Format"), [["csv", txt("Spreadsheet (CSV)")], ["json", "JSON"]], "csv")}
<p class="note">${t("The file is not encrypted: keep it in a safe place. The export is recorded in the log too.")}</p>`, t("Export"), async ({ from, until, kind }) => {
    const d = await ask("/api/log/export", { from, until });
    // The JSON keeps each message as it was saved, plus its text in the language of whoever exports.
    const content = kind === "json" ? JSON.stringify({ ...d, rows: d.rows.map((x) => ({ ...x, text: [say(x.action), say(x.detail)].filter(Boolean).join(": ") })) }, null, 1) : sheet(d.rows);
    saveFile(`sugaar-log-${from || first}-to-${until || S.today}.${kind}`, kind === "json" ? "application/json" : "text/csv", content);
    notify(txt("{n} action exported.|{n} actions exported.", { n: d.rows.length }) + (d.missing ? " " + txt("Warning: {n} number is missing from the sequence.|Warning: {n} numbers are missing from the sequence.", { n: d.missing }) : ""));
  });
}
