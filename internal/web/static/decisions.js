"use strict";
// What was decided about each vulnerability.
VIEWS.decisions = () => {
  return `<h1>${t("Decisions")}</h1><p class="sub">${t("Vulnerabilities you already analyzed: mitigated, not applicable, or whose risk you accepted. They stop showing as pending. They come back on their own if the decision expires, if they start being exploited or if the host becomes exposed to the internet.")}</p>
<div class="toolbar"><button class="primary" data-dec="new">${t("Record a decision")}</button></div>
${batchBar("decisions", `<button class="danger" data-batch="delete">${t("Delete selected")}</button>`)}
${table([selectAll(S.decisions.map((d) => d.id)), "CVE", t("Host"), t("Decision"), t("Reason"), t("Date"), t("Expires"), ""], S.decisions.map((d) => [mark(d.id, d.cve), cveButton(d.cve), d.component === "*" ? t("All") : typed(d.component), label(STATE, d.state) + reopenedOf(d), typed(d.reason), esc(date(d.date)), d.expires && d.expires < S.today ? `<span class="et warn">${t("Expired on {date}", { date: date(d.expires) })}</span>` : d.expires ? esc(date(d.expires)) : t("Does not expire"), `<button data-dec="${d.id}" aria-label="${t("Edit the decision on {cve}", { cve: d.cve })}">${t("Edit")}</button>`]))}`;
};
const reopenedOf = (d) => { const by = S.reopened[d.id]; return by ? `<small><span class="et warn">${t("Reopened")}</span> ${esc(by)}</small>` : ""; };
function decideBatch() {
  const hs = [...batch].map((k) => seenRows.get(k)).filter(Boolean), cves = hs.map(({ cve, component, view }) => ({ cve, component, view }));
  const kev = uniques(hs.filter((h) => h.kev)), places = [...new Set(hs.map((h) => h.component))];
  edit("decisions/batch", null, t("Decide on {n} vulnerability|Decide on {n} vulnerabilities", { n: cves.length }), `<p class="sub">${t("On {list}. They all get the same reason.", { list: raw(cutList(places, 5)) })}</p>${kev ? `<p class="note">${t("<b>{n} is in KEV:</b> already exploited.|<b>{n} are in KEV:</b> already exploited.", { n: kev })}</p>` : ""}`
    + decisionFields({ state: "not_applicable", reason: "", date: S.today, expires: "" }),
    (f) => ({ action: "decide", selected: cves, ...f }));
  expiryField();
}
const decisionFields = (n) => option("state", t("Decision"), Object.keys(STATE).map((k) => [k, labelText(STATE, k)]), n.state) + '<p class="sub" id="what-is"></p>'
  + field("reason", t("Reason"), n.reason, 'required maxlength="500"') + field("date", t("Date"), n.date, `type="date" required ${range(n.date, inMonths(-120), S.today)}`) + field("expires", t("Expires"), n.expires, 'type="date"', `${t("When it expires, the vulnerability appears again.")} <span id="expires-max"></span>`);
const WHAT_IS = { mitigated: m("It affects you, but you already protected it some other way. It is reviewed again when it expires."), accepted: m("It affects you, you know it and you live with it. It is reviewed again when it expires."), not_applicable: m("It does not affect you; for example, you do not use the part that fails. The expiry date is optional.") };
function expiryField() {
  const e = $("#e-state"), v = $("#e-expires"), proposal = inMonths(S.settings.expiry), previous = v.value, state = e.value;
  (e.onchange = () => {
    v.required = e.value !== "not_applicable";
    if (v.required && !v.value) v.value = proposal; else if (!v.required && v.value === proposal) v.value = "";
    $("#what-is").textContent = txt(WHAT_IS[e.value]);
    const max = inMonths(v.required ? 12 : 60), min = inDays(1), same = previous && e.value === state;
    v.min = same && previous < min ? previous : min; v.max = same && previous > max ? previous : max;
    $("#expires-max").textContent = v.required ? txt("At most, one year from now.") : txt("At most, five years from now.");
  })();
}
// What was known when deciding is saved too: if something else comes up later, the decision is reopened.
// It is what was on screen, even if the data changes while writing.
const NOTHING_KNOWN = JSON.stringify({ exploited: false, exposed: [] });
const viewOf = (x, component) => x.views[component.toLowerCase()] ?? NOTHING_KNOWN;
async function editDecision(d, base = {}, x = null) {
  if (d && !x) try { x = await vulnerability(d.cve); } catch (e) { return notify(e.message); }
  const hs = x?.findings || [];
  const n = d ? { ...d } : { cve: "", component: "", state: "mitigated", reason: "", date: S.today, expires: "", ...base };
  const r = hs.find((h) => h.reopened && h.cve === n.cve && (d ? h.reopened.id === d.id : h.component === n.component))?.reopened;
  if (d && r) { n.date = S.today; if (n.expires && n.expires < S.today) n.expires = ""; }
  const hosts = [...new Set([...S.inventory.map((i) => i.component), ...S.machines.flatMap((x) => x.places.map((l) => l.place)), n.component].filter((x) => x && x !== "*"))].sort(compare);
  edit("decisions", d, d ? t("Edit decision") : t("Record a decision"), (r ? `<p class="note">${t("<b>It is back:</b> {why}. You had decided «{state}: {reason}». If it still holds, save to confirm it.", { why: r.by, state: labelText(STATE, r.state), reason: r.reason })}</p>` : "")
    + field("cve", "CVE", n.cve, 'required maxlength="28" pattern="CVE-[0-9]{4}-[0-9]{4,19}" placeholder="CVE-2026-12345"')
    + option("component", t("Host"), [...(n.component ? [] : [["", txt("Choose a host")]]), ...hosts.map((x) => [x, x]), ["*", txt("All hosts")]], n.component) + decisionFields(n),
    async (f) => {
      const cve = f?.cve.trim();
      return { ...(f && { row: { ...f, view: viewOf(x?.cve === cve ? x : await vulnerability(cve), f.component) } }), ...(d && { original: d }) };
    });
  expiryField();
}
function decide(cve, component) {
  const x = known, r = x.findings.find((h) => h.component === component && h.reopened)?.reopened, p = r && S.decisions.find((x) => x.id === r.id);
  // What was decided for all hosts is reviewed only for this one.
  if (p && p.component !== "*") editDecision(p, {}, x); else editDecision(null, { cve, component, ...(p && { state: p.state, reason: p.reason }) }, x);
}
