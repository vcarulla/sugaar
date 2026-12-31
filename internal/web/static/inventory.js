"use strict";
// The products of each host.
VIEWS.inventory = (q) => {
  const search = (q.t || "").toLowerCase();
  const rows = S.inventory.filter((i) => [...Object.values(i), displayName(i.product), environmentName(i.label)].join(" ").toLowerCase().includes(search)).map((i) => ({ i, n: i.cves, p: i.priority || 9 })).sort((a, b) => a.p - b.p || b.n - a.n || displayName(a.i.product).localeCompare(displayName(b.i.product), locale));
  return `<h1>${t("Inventory")}</h1><p class="sub">${t("The result depends on this list. You can import it or add to it by hand.")}</p>
<div class="filters"><label class="search">${t("Search")}<input id="inv-t" type="search" maxlength="100" value="${esc(q.t)}" placeholder="${t("Product, host or note")}"></label><button data-inv="new">${t("Add by hand")}</button><button id="import" class="primary">${t("Import")}</button></div>
${batchBar("inventory", `<label class="checkbox">${t("Exposure")} <select id="l-exposure">${Object.keys(EXPOSURE).map((k) => `<option value="${k}">${label(EXPOSURE, k)}</option>`).join("")}</select></label><button class="primary" data-batch="exposure">${t("Apply")}</button>`)}
${table([selectAll(rows.map(({ i }) => i.id)), t("Priority"), t("Product"), t("Version"), t("Host"), t("Exposure"), t("Vulnerabilities"), t("Support"), t("Seen"), ""], rows.map(({ i, n, p }) => [mark(i.id, productAt(i)), p < 9 ? P(p) : i.version === "?" || i.strange ? t("Not assessed") : "—", `<b>${typed(displayName(i.product))}</b>${S.own.includes(i.product) ? ` <span class="et">${t("Own")}</span>` : ""}${unlisted(i.product) ? ` <span class="et warn">${t("By hand")}</span>${linkOffer(i)}` : ""}${i.note ? `<small>${typed(i.note)}</small>` : ""}`, `${esc(i.version)}${newOf(i)}${i.strange ? `<small>${t("It does not look like any published version of this product. Is it spelled correctly?")}</small>` : ""}`, `${hostLink(i.host, i.component)}<small>${esc(environmentName(i.label))}</small>`,
    `<span class="et${i.exposure === "internal" ? "" : " warn"}">${label(EXPOSURE, i.exposure)}</span>`, n ? `<a href="${href("vulnerabilities", { product: i.product, place: i.component })}">${num(n)}</a>` : S.systems.includes(i.product) ? `<a href="${href("hosts", { host: i.host })}">${t("See packages")}</a>` : noVulns(i), supportColumn(i), `<span class="nw">${esc(date(i.seen))}</span><small>${i.origin ? t("Automatic") : t("Added by hand")}</small>`, `<button data-inv="${i.id}" aria-label="${t("Edit {product} on {host}", { product: displayName(i.product), host: i.component })}">${t("Edit")}</button>`]))}`;
};
AFTER.inventory = () => {
  $("#inv-t").addEventListener("input", (e) => { setFilters({ t: e.target.value }); paint(); });
};
function supportColumn(i) {
  const ss = supportOf(i), worst = ss.find((s) => s.expired) || ss.find(expiringSoon) || ss.find((s) => !s.base);
  if (!worst) return `<small>${t("No data")}</small>`;
  return `<span class="${worst.expired || expiringSoon(worst) ? "et warn" : ""}">${supportText(worst)}</span>${upgrade(worst)}${worst.base ? `<small>${t("{system} in the container", { system: worst.base })}</small>` : ""}`;
}
// A product added by hand that now appears in the lists.
function linkOffer(i) {
  const to = S.link[i.product];
  if (!to) return "";
  const vendor = /^[aohf]:/.test(to) ? to.split(":")[1].replace(/_/g, " ") : "";
  return `<small>${t("It is in the lists.")} <button class="link" data-link="${i.id}">${vendor ? t("Link to {product}, by {vendor}", { product: displayName(to), vendor }) : t("Link to {product}", { product: displayName(to) })}</button></small>`;
}
function editInventory(i) {
  const n = i || { product: "", version: "", component: "", environment: "", exposure: "unknown", seen: S.today, note: "", origin: "" };
  const locked = (n.locked || "").split(" ").filter(Boolean), host = n.origin.split("/")[0], inherited = i && !i.environment && environmentOf(machineOf(i.host)) ? i.label : "";
  edit("inventory", i, i ? t("Edit product") : t("Add a product"), (locked.length ? `<p class="note">${t("What is in gray is read by Sugaar from <b>{host}</b> and updates on its own. If you delete it and it is still installed, it may come back.", { host })}</p>` : "") + searchBox(n.product)
    + field("version", t("Version"), n.version, `required maxlength="100" placeholder="${t("For example: {example}", { example: "2.4.62" })}"`, locked.includes("version") ? "" : t("The exact one, as the program shows it. If you do not know it, write ? and it is not assessed."))
    + withList(field("component", t("Which host is it on?"), n.component, `required maxlength="100" placeholder="${t("For example: {example}", { example: "web-server" })}"`))
    + option("exposure", t("Can it be reached from the internet?"), [["unknown", txt("I am not sure (treated as if it can)")], ["internal", txt("No: only from the network or through a VPN")], ["internet", txt("Yes")]], n.exposure)
    + `<details${n.note ? " open" : ""}><summary>${t("More details")}</summary>${environmentField("e-environment", n.environment, inherited ? txt("The host's: {name}", { name: environmentName(inherited) }) : txt("The host's"), "")}${field("seen", t("Version checked on"), n.seen, `type="date" required ${range(n.seen, inMonths(-120), S.today)}`)}${field("note", t("Note"), n.note, 'maxlength="250"')}</details>`
    + `<input type="hidden" name="origin" value="${esc(n.origin)}">`);
  $("#e-version").addEventListener("input", () => ($("#e-seen").value = S.today), { once: true });
  suggest($("#e-component"), hostNames(), newHost);
  for (const c of locked) if (c !== "product") $(`#e-${c}`).readOnly = true;
  if (!locked.length) return enableSearch();
  $("#e-prod").readOnly = true;
  if (locked.includes("product")) return;
  // A program may have been taken for another one with a similar name.
  $("#e-chosen").innerHTML = `<button type="button" class="link">${t("Is it not this product? Correct it")}</button>`;
  $("#e-chosen button").onclick = () => { $("#e-prod").readOnly = false; enableSearch(); $("#e-prod").select(); };
}
function importRows() {
  let text = "";
  const f = dialog(t("Import inventory"), `<p class="sub">${t("A CSV with the columns <code>product</code>, <code>version</code> and <code>host</code>. Optional: <code>environment</code>, <code>exposure</code>, <code>seen</code> and <code>note</code>. From Excel: Save as, CSV UTF-8.")}</p>
<label for="i-a">${t("File")}<input id="i-a" type="file" accept=".csv,.txt,text/csv" required></label><div id="i-v"></div>`, t("Import"),
  async () => { show(await ask("/api/import", { text }), txt("Inventory imported.")); complete(); }, `<button type="button" id="i-m">${t("Download an example")}</button>`);
  const err = $(".error", f), b = $("button.primary", f);
  b.disabled = true;
  $("#i-m").onclick = () => saveFile("sugaar-inventory-example.csv", "text/csv", "\ufeffproduct,version,host,environment,exposure,note\r\nnginx,1.28.0,web1,Production,internet,\r\npostgresql,17.2,db1,Production,internal,\r\n");
  $("#i-a").onchange = async (ev) => {
    err.hidden = true; b.disabled = true; $("#i-v").innerHTML = "";
    const a = ev.target.files[0]; if (!a) return;
    try {
      text = await readText(a);
      const rows = await ask("/api/import/review", { text }), wrong = rows.filter((x) => x.error), right = rows.filter((x) => !x.error), repeated = right.filter((x) => x.repeat).length, n = right.length - repeated;
      const counts = [`<b>${t("{n} new row|{n} new rows", { n })}</b>`, repeated ? t("{n} was already there|{n} were already there", { n: repeated }) : "", wrong.length ? t("{n} with an error|{n} with errors", { n: wrong.length }) : ""].filter(Boolean).join(", ");
      $("#i-v").innerHTML = `<p class="note">${counts}. ${wrong.length ? t("Fix the file and choose it again: nothing is imported halfway.") : ""}</p>
${table([t("Line"), t("Product"), t("Version"), t("Host"), t("Result")], [...wrong, ...right].slice(0, 100).map((x) => [x.line, esc(displayName(x.product)), esc(x.version), esc(x.component), x.error ? `<span class="error">${esc(x.error)}</span>` : x.repeat ? t("Already there") : unlisted(x.product) ? t("Not found in the lists: it is not assessed until you link it") : label(EXPOSURE, x.exposure)]))}${rows.length > 100 ? `<p class="sub">${t("Showing 100 of {total}, the ones with errors first.", { total: rows.length })}</p>` : ""}`;
      b.disabled = wrong.length > 0 || !n; b.textContent = n && !wrong.length ? txt("Import {n}", { n }) : txt("Import");
    } catch (x) { err.textContent = x.message; err.hidden = false; }
  };
}
