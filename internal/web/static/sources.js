"use strict";
// The lists that are downloaded, and the ones of this installation.
VIEWS.sources = () => {
  const f = S.sources, u = S.thresholds, withPatches = (k) => f.patches.filter((p) => p.system.startsWith(k === "microsoft" ? "windows" : k));
  const data = { kev: [f.kev.version, num(f.kev.rows), f.kev.time], epss: [f.epss.version, num(f.epss.rows), f.epss.time], nvd: [(f.nvd.version || "").slice(0, 10), num(f.nvd.rows), f.nvd.time], eol: ["", t("{n} product|{n} products", { n: Number(f.support.rows || 0) }), f.support.time] };
  for (const k of ["ubuntu", "debian", "microsoft"]) {
    const ps = withPatches(k);
    data[k] = ps.length ? [ps.map((p) => (k === "microsoft" ? p.value : p.system.split(":")[1])).join(", "), k === "microsoft" ? t("recent months") : num(ps.reduce((a, p) => a + Number(p.value), 0)), Math.min(...ps.map((p) => p.time))] : null;
  }
  const failed = (p) => (p.result === "halted" ? halted(p) : `<span class="et warn">${t("With an error")}</span><small>${esc(p.detail)}</small>`);
  const state = (k) => {
    if (disabled(k)) return `<span class="et warn">${t("Turned off")}</span>`;
    if (f.problems[k]) return failed(f.problems[k]);
    return data[k]?.[2] ? `${t("Up to date")}<small>${esc(whenAt(data[k][2]))}</small>` : data[k] ? t("Not downloaded yet") : `${t("Not needed")}<small>${t("There are no hosts with that system")}</small>`;
  };
  const RESULT = { ok: m("Saved"), halted: m("Halted"), error: m("Error") };
  const level = { high: pct(u.epss), medium: pct(u.epss_medium) };
  return `<h1>${t("Sources and method")}</h1><p class="sub">${t("The lists are downloaded in full and compared on this computer: nobody finds out which products you use.")}</p>
<div class="toolbar">${downloads() ? `<button id="force">${t("Check all the lists now")}</button>` : ""}</div>
${f.contradictions.map((x) => `<p class="note"><b>${t("The sources do not agree.")}</b> ${withCves(esc(x))}</p>`).join("")}
${table([t("Source"), t("What it contributes"), t("Version"), t("Records"), t("Status"), ""], f.officials.map(({ id: k }) => [`<b>${SOURCES[k][0]}</b><small>${t(SOURCES[k][1])}</small>${f.settings[k]?.address ? `<small>${t("From {address}", { address: new URL(f.settings[k].address).host })}</small>` : ""}`, t(SOURCES[k][2]), esc((!disabled(k) && data[k]?.[0]) || "—"), (!disabled(k) && data[k]?.[1]) || "—", state(k), `<button data-source="${k}" aria-label="${t("Set up {name}", { name: SOURCES[k][0] })}">${t("Set up")}</button>`]))}
<section class="panel"><h2>${t("Your sources")}</h2><p class="sub">${t("Add notices that are not in the public lists: from a vendor, an organization or your own team. They can add vulnerabilities or raise their priority, but they never hide or lower what the official ones say.")}</p>
${S.custom_sources.length ? table([t("Source"), t("Notices"), t("Products of yours it names"), t("Last load"), ""], S.custom_sources.map((p) => { const e = f.problems["custom:" + p.id]; return [`<b>${esc(p.name)}</b><small>${p.format === "csaf" ? "CSAF" : t("Spreadsheet")} · ${p.address ? `<span class="length">${esc(p.address)}</span>` : t("a file")}</small>`, `${num(p.notices)}${p.skipped ? `<small>${t("{n} item not understood|{n} items not understood", { n: p.skipped })}</small>` : ""}`, p.products ? num(p.products) : `<span class="et warn">${t("None")}</span>`, `<span class="nw">${moment(p.time)}</span>${e ? failed(e) : ""}`, `<div class="footer">${p.address ? "" : `<button data-custom="${p.id}">${t("Change file")}</button>`}<button data-drop="${p.id}">${t("Remove")}</button></div>`]; })) : ""}
<div class="toolbar"><button data-custom="new">${t("Add a source")}</button></div></section>
<section class="panel"><h2>${t("How downloads are protected")}</h2><p class="sub">${t("Everything is downloaded encrypted, and no site other than the chosen one is followed. An incomplete list is not used. If one changes abruptly, the previous one is kept and you are told. NVD files are also compared with their checksum. This makes tampering harder and easier to notice, but it is no guarantee: if someone alters the original site little by little, there is no way to know from here.")}</p>
<details><summary>${t("Download history")}</summary><p class="sub">${t("The last 100.")}</p>${f.history.length ? table([t("When"), t("Source"), t("Result"), t("File"), t("SHA-256 fingerprint")], f.history.map((x) => [`<span class="nw">${moment(x.time)}</span>`, esc(SOURCES[x.source]?.[0] || S.custom_sources.find((p) => "custom:" + p.id === x.source)?.name || txt("Removed source of your own")), `${label(RESULT, x.result)}<small>${esc(x.detail)}</small>`, x.address ? `<span class="length">${esc(x.address)}</span><small>${num(Math.ceil(x.size / 1024))} KB</small>` : "—", x.fingerprint ? `<code class="length">${esc(x.fingerprint)}</code>` : "—"])) : `<p>${t("No downloads recorded yet.")}</p>`}</details></section>
<section class="panel"><h2>${t("How the priority is assigned")}</h2><p class="sub">${t("It is based on the table that CISA, the US cybersecurity agency, published in June 2026. EPSS, which measures the probability of exploitation, is added to it. A «full attack» is one that can be automated and also gives total control. If the exposure is not confirmed, it is treated as internet.")}</p>${table([t("Priority"), t("On the internet or not confirmed"), t("Internal"), t("Suggested deadline")], [
    [t("Already exploited, and it can be automated or gives total control. Or a full attack with an EPSS of {high} or more", level), t("Already exploited, with a full attack")],
    [t("The rest of those already exploited. Or a full attack. Or an EPSS of {high} or more", level), t("The rest of those already exploited")],
    [t("It can be automated or gives total control, with an EPSS of {medium} or more", level), t("An EPSS of {high} or more", level)],
    [t("It can be automated or gives total control"), t("It can be automated. Or it gives total control, with an EPSS of {medium} or more", level)],
    [t("Everything else"), t("Everything else")]].map(([a, b], i) => [P(i + 1), a, b, esc(S.deadlines[i + 1])]))}<p class="sub">${t("On hosts of high importance, P2 to P4 go up one step. On those of low importance they go down one, except what is already exploited. Within each priority, what is already exploited goes first, then what ransomware uses, and then the highest EPSS and the highest CVSS. Leftovers that apt no longer updates stay in P5.")}</p></section>
<section class="panel"><h2>${t("Limits")}</h2>${bounds()}</section>
<section class="panel"><h2>${t("Coverage by product")}</h2><p class="sub">${t("Historical CVEs found for each product, whether or not they affect your version.")}</p>${table([t("Product"), t("CVEs in the database"), t("Name in NVD"), t("Vendor data")], f.products.map((p) => [esc(displayName(p.product)), p.cves ? num(p.cves) : '<span class="et warn">0</span>', p.nvd ? t("Yes") : t("It has none"), p.vendor ? t("Yes") : t("No")]))}</section>`;
};
AFTER.sources = () => { const b = $("#force"); if (b) { b.onclick = () => update(true); b.disabled = S.task.active; } };
// What each source contributes and what is lost without it.
const SOURCES = {
  kev: ["KEV", m("CISA, US government"), m("Vulnerabilities with confirmed exploitation."), m("There is no way to know which vulnerabilities are already being exploited: nothing reaches P1 or P2 for that reason.")],
  epss: ["EPSS", m("FIRST and Empirical Security"), m("Probability of exploitation within 30 days. It is an estimate."), m("There is no way to know which vulnerabilities are more likely to be exploited: they are sorted by KEV and CVSS.")],
  nvd: ["NVD", m("NIST, US government"), m("All published vulnerabilities: affected versions and CVSS. Also those of macOS, because Apple does not publish a list for programs."), m("Products are not assessed and the search box is left almost empty. Turning it on again downloads everything from scratch.")],
  eol: ["endoflife.date", m("Volunteer community"), m("End of support and latest version of each branch."), m("There is no warning about what is no longer supported.")],
  ubuntu: ["Ubuntu", "Canonical", m("Patches for the system packages."), m("Ubuntu packages are not assessed.")],
  debian: ["Debian", m("Debian Project"), m("Patches for the system packages."), m("Debian packages are not assessed.")],
  microsoft: ["Microsoft", "Microsoft", m("The build that fixes each Windows vulnerability."), m("Windows is not assessed.")],
};
const halted = (p) => `<span class="et warn">${t("Halted")}</span><small>${t("The previous data is still in use.")}</small>${p.halted.map((x) => `<small><b>${esc(x.address.split("/").pop() || txt("File"))}</b>: ${esc(x.detail)}.</small><button class="link" data-accept="${esc(x.fingerprint)}">${t("I checked it, accept")}</button>`).join("")}`;
const disabled = (id) => !!S.sources.settings[id]?.disabled;
const disabledSources = () => Object.keys(SOURCES).filter(disabled);
const sourcesNotice = () => {
  const xs = disabledSources(), stopped = Object.values(S.sources.problems).some((p) => p.result === "halted");
  return (xs.length ? `<p class="note"><b>${t("{n} source turned off: {list}.|{n} sources turned off: {list}.", { n: xs.length, list: xs.map((k) => SOURCES[k][0]) })}</b> ${xs.map((k) => t(SOURCES[k][3])).join(" ")} <a href="#sources">${t("Change")}</a></p>` : "")
    + (stopped ? `<p class="note">${t("<b>A list changed abruptly and was not accepted.</b> The previous data is still in use.")} <a href="#sources">${t("Review")}</a></p>` : "");
};
// Whether there is anything to download: an official source turned on, or one of your own with an address.
const downloads = () => disabledSources().length < Object.keys(SOURCES).length || S.custom_sources.some((p) => p.address);
function editSource(k) {
  const o = S.sources.officials.find((x) => x.id === k), a = S.sources.settings[k] || {}, [name, , what, without] = SOURCES[k];
  const help = o.folder ? t("For networks with no internet access. Left empty, the official one is used. It has to be https and a folder with the same file names, ending in /. Use only a copy you trust.") : t("For networks with no internet access. Left empty, the official one is used. It has to be https. Use only a copy you trust.");
  dialog(name, `<p class="sub">${t(what)}</p>${option("usage", t("Use this source?"), [["yes", txt("Yes")], ["no", txt("No, turn it off")]], a.disabled ? "no" : "yes")}<p class="note" id="e-without">${t(without)}</p>
<details${a.address ? " open" : ""}><summary>${t("Use a copy of your own")}</summary>${field("address", t("Address"), a.address || "", `type="url" maxlength="500" placeholder="${esc(o.address)}"`, help)}</details>`, t("Save"), async (f) => {
    show(await ask("/api/sources", { id: k, disabled: f.usage === "no", address: f.address.trim() }), txt("Saved."));
    update();
  });
  const view = () => ($("#e-without").hidden = $("#e-usage").value === "yes"); $("#e-usage").onchange = view; view();
}
function editCustom(id) {
  const p = S.custom_sources.find((x) => String(x.id) === id), action = p ? txt("Replace") : txt("Add");
  let accept = "";
  const form = dialog(p ? t("Change the file of {name}", { name: p.name }) : t("Add a source"), `${p ? `<p class="sub">${t("The new file replaces all the notices of the previous one.")}</p>` : field("name", t("Name"), "", `required minlength="2" maxlength="60" placeholder="${t("For example: Notices from my vendor")}"`)
    + option("format", t("Format"), [["csv", txt("Spreadsheet (CSV) or JSON list")], ["csaf", txt("CSAF 2.0: the one many vendors publish")]], "csv")
    + option("origin", t("Where does it come from?"), [["file", txt("From a file")], ["address", txt("From an address: it is checked once a day")]], "file")
    + `<div id="e-remote" hidden>${field("address", t("Address"), "", 'type="url" maxlength="500" placeholder="https://"', t("It has to be https and point to the file, not to a page."))}</div>`}
<label for="e-file" id="e-local">${t("File")}<input id="e-file" type="file" accept=".csv,.txt,.json"></label>
<div id="e-help"><p class="sub">${t("Columns: <code>cve</code>, <code>product</code>, <code>versions</code>, <code>exploited</code>, <code>cvss</code> and <code>note</code>. Only the first is required. Without a product, the notice applies to that CVE on any host. In versions you can write, for example, {examples}, and separate several with {separator}. In JSON it is a list of objects with those same names. Up to 3 MB.", { examples: ["2.4.49", "< 2.4.50", ">= 2.4.0 < 2.4.50", "*"].map((x) => raw(`<code>${esc(x)}</code>`)), separator: raw("<code>|</code>") })}</p><button type="button" class="link" id="e-example">${t("Download an example")}</button></div>
<div class="note" id="e-doubts" role="alert" hidden></div>`, esc(action), async (f) => {
    const a = $("#e-file").files[0], before = new Set(S.custom_sources.map((y) => y.id));
    if (!remote() && !a) throw new Error(txt("Choose the file."));
    let fresh;
    try {
      fresh = await ask("/api/sources/custom", { id: p?.id || 0, name: f.name || "", format: format(), address: remote() ? f.address.trim() : "", text: remote() ? "" : await readText(a), accept });
    } catch (x) {
      if (!x.confirm) throw x;
      accept = x.confirm.fingerprint; button.textContent = txt("Use it anyway");
      doubts.innerHTML = `${t("<b>Check it before going on.</b> Nothing has been saved yet.")}<ul>${x.confirm.reasons.map((y) => `<li>${esc(y)}</li>`).join("")}</ul>${t("It may be right if it is a large or new list. If you did not expect it to be like this, cancel and talk to whoever gave it to you.")}`;
      doubts.hidden = false; doubts.scrollIntoView({ block: "nearest" });
      return false;
    }
    const x = fresh.custom_sources.find((y) => (p ? y.id === p.id : !before.has(y.id)));
    show(fresh, !p ? txt("Source saved: {n} notice.|Source saved: {n} notices.", { n: x.notices }) : x.time === p.time ? txt("It is the same as the one already there: nothing changed.") : txt("File replaced: {before} notices before, {now} now.", { before: p.notices, now: x.notices }));
  });
  const button = $("button.primary", form), doubts = $("#e-doubts");
  const remote = () => $("#e-origin")?.value === "address", format = () => p?.format || $("#e-format").value;
  const view = () => { if ($("#e-remote")) $("#e-remote").hidden = !remote(); $("#e-local").hidden = remote(); $("#e-help").hidden = format() !== "csv"; };
  if (!p) $("#e-origin").onchange = $("#e-format").onchange = view;
  view();
  $("#e-example").onclick = () => saveFile("sugaar-source-example.csv", "text/csv", sheet([
    { cve: "CVE-2026-00001", product: txt("My Program"), versions: ">= 3.0 < 3.4", exploited: "no", cvss: "7.5", note: txt("Notice from the vendor") },
    { cve: "CVE-2021-41773", product: "", versions: "", exploited: "yes", cvss: "", note: txt("We saw it used in our industry") }]) + "\r\n");
  // What was accepted was that content: if anything changes, it is checked again.
  form.addEventListener("input", () => { accept = ""; doubts.hidden = true; button.textContent = action; });
}
