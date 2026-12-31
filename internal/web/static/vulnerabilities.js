"use strict";
// The list of vulnerabilities, its export and the card of each one.
VIEWS.vulnerabilities = (q) => {
  const options = (vs, chosen, show = (x) => x) => `<option value="">${t("All")}</option>` + vs.map((v) => `<option value="${esc(v)}"${String(v) === chosen ? " selected" : ""}>${esc(show(v))}</option>`).join("");
  const sorted = (xs) => [...xs].sort((a, b) => compare(displayName(a), displayName(b)));
  return `<h1>${t("Vulnerabilities")}</h1><div class="filters" id="filters">
<label class="search">${t("Search")}<input id="f-t" type="search" maxlength="100" name="t" value="${esc(q.t)}" placeholder="${t("CVE, product, CWE or text")}"></label>
<label>${t("Priority")}<select id="f-p" name="p">${options([1, 2, 3, 4, 5], q.p, (p) => "P" + p)}</select></label>
<label>${t("Type")}<select id="f-kind" name="kind">${options(["product", "pkg"], q.kind, (x) => (x === "product" ? txt("Products") : txt("System packages")))}</select></label>
<label>${t("Product")}<select id="f-product" name="product">${options(sorted(S.options.products), q.product, displayName)}</select></label>
<label>${t("Host")}<select id="f-place" name="place">${options(sorted(S.options.places), q.place)}</select></label>
${environments().length ? `<label>${t("Environment")}<select id="f-env" name="env">${options([...new Set([...environments(), ...(q.env ? [q.env] : [])])], q.env, environmentName)}</select></label>` : ""}
<label>${t("Exposure")}<select id="f-exposure" name="exposure">${options(Object.keys(EXPOSURE), q.exposure, (x) => labelText(EXPOSURE, x))}</select></label>
<label>${t("Severity")}<select id="f-severity" name="severity">${options(Object.keys(SEVERITY), q.severity, (x) => labelText(SEVERITY, x))}</select></label>
<label class="checkbox"><input id="f-kev" type="checkbox" name="kev"${q.kev ? " checked" : ""}>${t("KEV only")}</label>
<label class="checkbox"><input id="f-decided" type="checkbox" name="decided"${q.decided ? " checked" : ""}>${t("Include those with a decision")}</label></div><div id="list"></div>`;
};
AFTER.vulnerabilities = () => {
  joinList();
  $("#filters").addEventListener("input", (e) => { setFilters({ [e.target.name]: e.target.type === "checkbox" ? (e.target.checked ? "1" : "") : e.target.value }); joinSoon(); });
};
const fix = (h) => (h.action === "loose" ? t("Remove the leftover") : h.action === "reboot" ? t("On restart") : h.fixed ? `≥ ${esc(h.fixed)}` : h.latest && h.latest !== h.version ? `&gt; ${esc(h.latest)}` : t("Not stated"));
// Takes safe HTML and turns each CVE in it into a button.
const withCves = (html) => html.replace(/CVE-\d{4}-\d+/g, (c) => cveButton(c));
const cveButton = (c) => `<button class="link nw" data-cve="${esc(c)}">${esc(c)}</button>`;
const COLS = [["priority", m("Priority")], ["cve", "CVE"], ["product", m("Product")], ["component", m("Host")], ["cvss", "CVSS"], ["epss", "EPSS"], ["fixed", m("Fixed in")], ["published", m("Published")]];
const FILTERS = ["t", "p", "kind", "product", "place", "host", "env", "exposure", "severity", "kev", "decided", "reopened", "o", "d"];
const filters = (more = {}) => { const { q } = path(); return new URLSearchParams({ ...Object.fromEntries(FILTERS.filter((k) => q[k]).map((k) => [k, q[k].slice(0, 100)])), ...more }); };
// Asked by the page on its own, it does not count as someone using it.
let onItsOwn = false;
const reading = (what) => `/api/${onItsOwn ? "refresh/" : ""}${what}`;
let shown = null, asked = 0;
// The program filters, sorts and pages. Meanwhile, what was there stays.
async function joinList(then) {
  const turn = ++asked, { q } = path();
  if (shown) listHtml(q);
  $("#list").setAttribute("aria-busy", "true");
  let x;
  try { x = await ask(`${reading("findings")}?${filters({ page: parseInt(q.page) || 1 })}`); } catch (e) {
    if (turn === asked && $("#list")) { $("#list").innerHTML = `<p class="error" role="alert">${esc(e.message)}</p>`; shown = null; }
    return;
  }
  // Another request was made or another section was opened: this answer is old.
  if (turn !== asked || !$("#list")) return;
  shown = x;
  if (!batch.size) seenRows.clear();
  remember(x.rows);
  listHtml(q);
  $("#list").removeAttribute("aria-busy");
  then?.();
}
let typing;
const joinSoon = () => { clearTimeout(typing); typing = setTimeout(() => { if ($("#list")) joinList(); }, 200); };
function listHtml(q) {
  const { rows, total, unique: n, page, pages } = shown;
  $("#list").innerHTML = `<div class="toolbar"><span class="n" role="status">${total !== n ? t("{n} vulnerability in {total} installations|{n} vulnerabilities in {total} installations", { n, total }) : vulnCount(n)}</span>${Object.keys(q).some((k) => !["o", "d", "page"].includes(k)) ? `<button data-clear>${t("Clear filters")}</button>` : ""}<button data-download="csv">${t("Export CSV")}</button><button data-download="json">${t("Export JSON")}</button></div>
${batchBar("decisions", `<button data-batch="all">${t("Select all {n} in the filter", { n: total })}</button><button class="primary" data-batch="decide">${t("Record a decision")}</button>`)}
<div class="table">${total ? `<table class="stack"><thead><tr><th scope="col">${selectAll(rows.filter((h) => !h.decision).map(findingKey))}</th>${COLS.map(([k, title]) => `<th scope="col"${/cvss|epss/.test(k) ? ' class="num"' : ""}${q.o === k ? ` aria-sort="${q.d ? "descending" : "ascending"}"` : ""}><button data-sort="${k}">${t(title)}${q.o === k ? (q.d ? " ↓" : " ↑") : ""}</button></th>`).join("")}</tr></thead><tbody>${rows.map((h) => {
    const c = [P(h.priority), `${cveButton(h.cve)}${h.kev ? ' <span class="et warn">KEV</span>' : ""}${h.exploitation === "active" ? ` <span class="et warn">${t("Active exploitation")}</span>` : h.exploitation === "poc" ? ` <span class="et">${t("Public proof of concept")}</span>` : ""}${h.decision ? ` <span class="et">${label(STATE, h.decision.split(":")[0])}</span>` : h.reopened ? ` <span class="et warn" title="${esc(h.reopened.by)}">${t("Reopened")}</span>` : ""}<small>${esc(h.description)}</small>`, `<span class="nw">${esc(displayName(h.product))}</span><small>${esc(h.version)}</small>`, `${esc(h.component)}<small>${h.environment ? esc(environmentName(h.environment)) + " · " : ""}${label(EXPOSURE, h.exposure)}</small>`, `${score(h.cvss)}<small>${label(SEVERITY, severity(h.cvss))}</small>`, pct(h.epss), `<span class="nw">${fix(h)}</span>`, `<span class="nw">${esc(date(h.published))}</span>`];
    return `<tr><td data-l="${t("Select")}"><div>${h.decision ? "" : mark(findingKey(h), txt("{product} on {host}", { product: h.cve, host: h.component }))}</div></td>${c.map((x, i) => `<td data-l="${t(COLS[i][1])}"${i === 4 || i === 5 ? ' class="num"' : ""}><div>${x}</div></td>`).join("")}</tr>`;
  }).join("")}</tbody></table>` : `<p class="empty">${t("No vulnerability matches these filters.")}</p>`}</div>
${pages > 1 ? `<div class="toolbar"><span class="n">${t("Page {page} of {total}", { page, total: pages })}</span><button data-page="${page - 1}"${page < 2 ? " disabled" : ""}>${t("Previous")}</button><button data-page="${page + 1}"${page >= pages ? " disabled" : ""}>${t("Next")}</button></div>` : ""}`;
  countBatch();
}

// --- export ---
// A text starting with = + - @ would run as a formula when opened in a spreadsheet.
function cell(x) {
  const s = say(x);
  return `"${(typeof x !== "number" && /^[=+\-@\t\r]/.test(s) ? "'" + s : s).replace(/"/g, '""')}"`;
}
const sheet = (hs, k = Object.keys(hs[0])) => "\ufeff" + [k, ...hs.map((h) => k.map((c) => h[c]))].map((f) => f.map(cell).join(",")).join("\r\n");
const EXPORTED = ["cve", "kind", "product", "version", "host", "component", "environment", "exposure", "seen", "priority", "reason", "certainty", "kev", "ransomware", "exploitation", "automatic", "control", "attack_from", "review", "epss", "percentile", "cvss", "published", "fixed", "latest", "action", "decision", "sources", "exploited_per", "reopened", "vector", "cwe", "description"];
let exporting = false;
async function exportFindings(kind) {
  if (exporting) return;
  exporting = true;
  const q = filters(), parts = [], json = kind === "json";
  try {
    for (let page = 1, pages = 1, stamp; page <= pages; page++) {
      q.set("page", page);
      const x = await ask(`/api/findings/export?${q}`);
      if (!x.total) return notify(txt("There is nothing to export."));
      if (stamp && stamp !== x.stamp) throw new Error(txt("The data changed during the export. Nothing was saved: try again."));
      ({ pages, stamp } = x);
      const hs = x.rows.map((h) => ({ ...h, reason: say(h.reason), reopened: h.reopened && say(h.reopened.by) }));
      if (json) parts.push(hs.map((h) => JSON.stringify(h, null, 1)).join(",\n"));
      else { const text = sheet(hs, EXPORTED); parts.push(page === 1 ? text : text.slice(text.indexOf("\r\n") + 2)); }
      if (pages > 5) notify(txt("Exporting: {n} of {total}.", { n: page, total: pages }));
    }
    saveFile(`sugaar-${S.today}.${kind}`, json ? "application/json" : "text/csv", ...(json ? ["[", parts.join(",\n"), "]"] : [parts.join("\r\n")]));
  } catch (e) { notify(e.message); } finally { exporting = false; }
}

// --- card ---
const IMPACT = { N: m("No impact"), L: m("Low impact"), H: m("High impact") }, IMPACT2 = { N: m("No impact"), P: m("Partial"), C: m("Complete") };
const AV = { N: m("From the network"), A: m("Adjacent local network"), L: m("Local access"), P: m("Physical access") };
const PR = { N: m("None"), L: m("Low privileges"), H: m("High privileges") };
const VECTOR = {
  3: { AV: [m("Attack vector"), AV], AC: [m("Complexity"), { L: m("Low"), H: m("High") }], PR: [m("Privileges required"), PR], UI: [m("User interaction"), { N: m("Not needed"), R: m("Required") }], S: [m("Scope"), { U: m("Unchanged"), C: m("It affects other components") }], C: [m("Confidentiality"), IMPACT], I: [m("Integrity"), IMPACT], A: [m("Availability"), IMPACT] },
  4: { AV: [m("Attack vector"), AV], AC: [m("Complexity"), { L: m("Low"), H: m("High") }], AT: [m("Prior requirements"), { N: m("None"), P: m("Present") }], PR: [m("Privileges required"), PR], UI: [m("User interaction"), { N: m("Not needed"), P: m("Passive"), A: m("Active") }], VC: [m("Confidentiality"), IMPACT], VI: [m("Integrity"), IMPACT], VA: [m("Availability"), IMPACT], SC: [m("Confidentiality of other systems"), IMPACT], SI: [m("Integrity of other systems"), IMPACT], SA: [m("Availability of other systems"), IMPACT] },
  2: { AV: [m("Attack vector"), AV], AC: [m("Complexity"), { L: m("Low"), M: m("Medium"), H: m("High") }], Au: [m("Authentication"), { N: m("Not needed"), S: m("Once"), M: m("Several times") }], C: [m("Confidentiality"), IMPACT2], I: [m("Integrity"), IMPACT2], A: [m("Availability"), IMPACT2] },
};
function vector(d) {
  const parts = VECTOR[(d.cvss_ver || "")[0]];
  if (!parts || !d.vector) return "";
  const v = Object.fromEntries(d.vector.split("/").map((x) => x.split(":")));
  return `<h3>${t("How it is attacked and what impact it has")}</h3><dl>${Object.entries(parts).filter(([k]) => v[k]).map(([k, [title, values]]) => `<dt>${t(title)}</dt><dd>${label(values, v[k])}</dd>`).join("")}</dl><p><code>${esc(d.vector)}</code></p>`;
}
const REFERENCE = { Patch: m("Patch"), "Vendor Advisory": m("Vendor advisory"), Exploit: m("Exploit"), "Third Party Advisory": m("Third-party advisory"), "Release Notes": m("Release notes"), Mitigation: m("Mitigation") };
const ATTACK = { CISA: m("according to CISA"), CVSS: m("inferred from the CVSS"), "": m("assumed to be total") };
const EXPLOITATION = { active: m("Active"), poc: m("Public proof of concept"), none: m("No evidence") };
const vulnerability = (cve) => ask(`/api/vulnerability?${new URLSearchParams({ cve })}`);
let known = null, cards = 0; // the card on screen
async function card(cve) {
  const turn = ++cards;
  let x;
  try { x = await vulnerability(cve); } catch (e) { return notify(e.message); }
  if (turn !== cards) return; // another one was opened meanwhile
  known = x;
  const d = x.detail, hs = x.findings, f = $("#card");
  const outside = (url, text) => `<a href="${esc(url)}" target="_blank" rel="noreferrer">${text}</a>`;
  const nvd = outside(`https://nvd.nist.gov/vuln/detail/${cve}`, t("See in NVD"));
  const hdr = `<div class="hdr"><div><h2>${esc(cve)}</h2>${hs[0] ? `${P(hs[0].priority)} ${esc(hs[0].reason)}` : ""}</div><button data-close>${t("Close")}</button></div>`;
  const s = S.sources.orphans[cve];
  if (!d && s) f.innerHTML = `${hdr}<p class="note">${t("<b>It is already being exploited, according to CISA, but NVD does not have it or withdrew it.</b> Without NVD there is no way to know which versions it affects, so Sugaar cannot tell you whether it concerns you. Check whether you use the product and follow what CISA says.")}</p><h3>${t("According to CISA")}</h3><p><b>${esc(s.name)}</b><br>${esc(s.action)}<br>${s.due ? t("On the list since {date}. CISA deadline: {due}", { date: date(s.added), due: date(s.due) }) : t("On the list since {date}", { date: date(s.added) })}</p><p>${outside(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${cve}`, t("See in CISA"))} · ${outside(`https://www.cve.org/CVERecord?id=${cve}`, t("See in CVE.org"))} · ${nvd}</p>`;
  else if (!d) f.innerHTML = `${hdr}<p>${t("Today it does not affect any version in the inventory.")}</p><p>${nvd}</p>`;
  else {
    const h = hs[0], custom = hs.find((x) => x.exploited_per), from = label(ATTACK, h.attack_from);
    const box = (title, value, note = "", small = true) => `<div><small>${title}</small><b${small ? ' class="words"' : ""}>${value}</b>${note && `<small>${note}</small>`}</div>`;
    f.innerHTML = `${hdr}<div class="data">${box(`CVSS ${esc(d.cvss_ver)}`, score(h.cvss), label(SEVERITY, severity(h.cvss)), false)}${box(t("EPSS at 30 days"), pct(h.epss), t("percentile {value}", { value: Math.round(h.percentile * 100) }), false)}
${box("KEV", h.kev ? t("Yes") : t("No"), h.kev ? t("since {date}", { date: date(h.kev) }) : t("not listed"), false)}${box(t("Exploitation (SSVC)"), Object.hasOwn(EXPLOITATION, h.exploitation) ? label(EXPLOITATION, h.exploitation) : t("No data"))}${box(t("Can be automated"), h.attack_from ? (h.automatic ? t("Yes") : t("No")) : t("No data"), from)}${box(t("Control it gives"), h.attack_from ? (h.control ? t("Total") : t("Partial")) : t("No data"), from)}${box(t("Ransomware"), h.ransomware ? t("Known use") : t("No record"))}${box(t("Published"), esc(date(h.published)))}</div>
<p>${d.description ? esc(d.description) : t("The official lists do not describe it yet.")}</p>${custom ? `<p class="note"><b>${t("Exploitation reported by {source}.", { source: custom.exploited_per })}</b> ${h.kev ? t("It is also in KEV.") : t("It is not in KEV.")}</p>` : ""}${hs.some((x) => x.review) ? `<p class="note">${t("<b>Look for traces of an intrusion.</b> It is already being exploited and gives total control: before fixing it, save the host's logs and check whether anyone got in. Fixing it closes the door, but does not remove anyone who already came through.")}</p>` : ""}${d.custom.length ? `<h3>${t("According to your sources")}</h3>${d.custom.map((x) => `<p><b>${esc(x.source)}</b><br>${esc(x.note)}</p>`).join("")}` : ""}${h.kev ? `<h3>${t("According to CISA")}</h3><p><b>${esc(d.kev_name)}</b><br>${esc(d.kev_action)}${d.kev_due ? `<br>${t("CISA deadline: {date}", { date: date(d.kev_due) })}` : ""}</p>` : ""}
<h3>${t("Where it affects you")}</h3>${table([t("Priority"), t("Host"), t("Version"), t("Fixed in"), t("Decision")], hs.map((x) => [P(x.priority), `${esc(displayName(x.product))}<small>${esc(x.component)} · ${label(EXPOSURE, x.exposure)}</small><small>${t("According to {list}", { list: x.sources.map((k) => (k === VENDOR ? txt("the vendor") : k)) })}</small>`, `${esc(x.version)}${x.certainty === "probable" ? `<small>${t("Probable: NVD does not give the exact range")}</small>` : ""}`, fix(x), x.decision ? decided(x.decision) : `${x.reopened ? `<b>${t("It is back")}</b><small>${esc(x.reopened.by)}</small><small>${t("Before: {state}: {reason}", { state: labelText(STATE, x.reopened.state), reason: x.reopened.reason })}</small>` : ""}<button data-decide="${esc(cve)}" data-comp="${esc(x.component)}">${x.reopened ? t("Review") : t("Record")}</button>`]))}
${vector(d)}${d.cwe.length ? `<h3>${t("Type of weakness")}</h3><p>${d.cwe.map((c) => outside(`https://cwe.mitre.org/data/definitions/${c.slice(4)}.html`, esc(c))).join(", ")}</p>` : ""}
<h3>${t("References")}</h3><ul class="refs"><li>${nvd}</li>${d.refs.filter(([url]) => /^https?:\/\//.test(url)).map(([url, tags]) => `<li>${outside(url, esc(url))}${tags.length ? ` <span class="et">${tags.map((x) => label(REFERENCE, x)).join(", ")}</span>` : ""}</li>`).join("")}</ul>
<p class="sub">${t("Status in NVD: {state}. Last modified: {date}.", { state: d.state || txt("no data"), date: date(d.modified) })}</p>`;
  }
  if (!f.open) f.showModal();
  f.scrollTop = 0;
}
const VENDOR = "Vendor"; // how the server names a notice from the manufacturer itself
// A decision comes as «state: reason».
const decided = (x) => { const i = x.indexOf(":"); return `${label(STATE, x.slice(0, i))}${esc(x.slice(i))}`; };
