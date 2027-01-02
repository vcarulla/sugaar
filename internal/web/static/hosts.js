"use strict";
// The hosts and what to do on each one.
VIEWS.hosts = (q) => {
  const one = machineOf(q.host);
  if (one) return hostCard(one);
  const rows = S.machines.map((machine) => {
    return { machine, n: machine.cves, p: machine.priority || 9, inv: productsOf(machine.host) };
  }).sort((a, b) => a.p - b.p || b.n - a.n || a.machine.host.localeCompare(b.machine.host, locale));
  return `<h1>${t("Hosts")}</h1><p class="sub">${t("Everything about each machine in one place: what it runs, what it is missing and who looks after it.")}</p><div class="toolbar"><button class="primary" data-add="">${t("Add a host")}</button></div>${oddPanel()}
${table([t("Priority"), t("Host"), t("System"), t("Products"), t("Vulnerabilities"), t("Patches"), t("Pending"), t("Importance"), t("Owner"), t("Last report")], rows.map(({ machine, n, p, inv }) => [p < 9 ? P(p) : "—", `<b>${hostLink(machine.host)}</b>${environmentOf(machine) ? `<small>${esc(environmentName(environmentOf(machine)))}</small>` : ""}`, machine.places.filter((l) => l.place === machine.host).map(system).join("") || macOf(machine.host) || `<small>${t("No packages read")}</small>`,
    num(inv.filter((i) => !S.systems.includes(i.product)).length), num(n), machine.places.length && !machine.places.every(unchecked) ? num(machine.patches) : "—", pendingOf(machine), label(IMPORTANCE, machine.card.importance), esc(machine.card.owner || "—"), lastReport(machine.host)]))}${agentsPanel()}`;
};
AFTER.hosts = (q) => {
  const x = $("#close-network");
  if (x) x.onclick = () => submit("/api/agents/close", {}, txt("Reports paused."));
  const y = $("#open-network");
  if (y) y.onclick = () => submit("/api/agents/open", {}, txt("Reports are being received again. The hosts try again on their own."));
  for (const b of document.querySelectorAll("[data-reconnect]")) b.onclick = () => connect(b.dataset.reconnect);
  for (const b of document.querySelectorAll("[data-remove]")) b.onclick = () => {
    const host = b.dataset.remove, theirs = S.inventory.filter((i) => i.origin.startsWith(host + "/")).length;
    if (agentOf(host) && theirs) return dialog(t("Disconnect {host}", { host }), `<p class="sub">${t("It will not be able to report until you connect it again with a new code.")}</p>
<label class="checkbox"><input type="checkbox" name="data"><span>${t("Also delete the {n} product it reported|Also delete the {n} products it reported", { n: theirs })}</span></label>`, t("Disconnect"),
      ({ data }) => submit("/api/agents/remove", { host, data: !!data }, data ? txt("Host disconnected and its inventory deleted.") : txt("Host disconnected. Its data stays until you delete it.")));
    if (sure(b, txt("Disconnect?"))) return submit("/api/agents/remove", { host: b.dataset.remove }, txt("Host disconnected. Its data stays until you delete it."));
    b.classList.add("danger");
  };
  const f = $("#f-host");
  if (f) f.onsubmit = (e) => { e.preventDefault(); submit("/api/card", { host: q.host, ...Object.fromEntries(new FormData(f)) }, txt("Host details saved.")); };
  if (f) { const b = $("button.primary", f); b.disabled = true; f.oninput = () => (b.disabled = !hasChanges(f)); }
};
const ACTION = { update: m("Update the system"), reboot: m("Restart: the fixed kernel is already installed"), pro: m("Only with Ubuntu Pro"), loose: m("Leftovers that apt no longer updates") };
const ODD = {
  identity: [m("Someone used an old identity"), m("That identity has already been replaced. It may be an agent installed twice or a restored copy of the host. If it is not that, someone may have copied it: check who got into that host."), "warn"],
  address: [m("It reports from another address"), m("This is normal if the router changed its address or if it is a laptop that moves around. If not, check that it is the same host.")],
  missing: [m("Many programs disappeared"), m("This is normal after a cleanup or a reinstall. If nobody touched the host, compare with what it has installed.")],
  downgraded: [m("Some versions are older than before"), m("This is normal if an update was rolled back or a backup was restored. Vulnerabilities that were already fixed may be back.")],
  system: [m("Its operating system changed"), m("This is normal if it was reinstalled. If not, it may be another host taking its place.")],
};
function oddPanel() {
  if (!S.suspicions.length) return "";
  return `<section class="panel"><h2>${t("To review")}</h2><p class="sub">${t("Unusual things in what the hosts report. There is almost always an explanation. Having no notices does not guarantee that a host is telling the truth.")}</p>
${table([t("Host"), t("What happened"), t("When"), ""], S.suspicions.map((x) => { const [title, what, warn] = ODD[x.kind] || []; return [`<b>${hostLink(x.host)}</b>`, `${warn ? `<span class="et warn">${t(title)}</span>` : `<b>${title ? t(title) : esc(x.kind)}</b>`}${x.detail ? `<small>${esc(x.detail)}</small>` : ""}${what ? `<small>${t(what)}</small>` : ""}`, `<span class="nw">${moment(x.time)}</span>${x.times > 1 ? `<small>${t("{n} time|{n} times", { n: x.times })}</small>` : ""}`, `<button data-reviewed="${x.id}">${t("I checked it")}</button>`]; }))}</section>`;
}
const hoursSince = (x) => (Date.now() - new Date(x)) / 36e5;
const waiting = (i) => (expired(i) ? `<span class="et warn">${t("The code expired")}</span>` : t("Waiting for it to connect"));
function lastReport(e) {
  const a = agentOf(e), inv = invitationOf(e);
  if (!a) return inv ? waiting(inv) : "—";
  if (!a.seen) return `<span class="et warn">${t("It has not reported yet")}</span>`;
  return `<span class="nw">${moment(a.seen)}</span>${hoursSince(a.seen) > silence(a) ? `<span class="et warn">${t("No report for more than {time}", { time: minutes(silence(a) * 60) })}</span>` : nextReport(a) ? `<small>${nextReport(a)}</small>` : ""}${a.notices.length ? `<small>${t("{n} notice|{n} notices", { n: a.notices.length })}</small>` : ""}`;
}
const daysOf = (secs) => Math.floor((Date.now() / 1000 - secs) / 86400);
// Without the list of its system nothing can be said about its patches.
const unchecked = (l) => !S.sources.patches.some((p) => p.time && p.system === (isWindows(l) ? "windows" : `${l.distro}:${l.version}`));
const staleLists = (l) => l.lists && daysOf(l.lists) > 7;
function pendingOf(machine) {
  const p = [];
  if (machine.places.some((l) => l.reboot)) p.push(t("Restart"));
  if (machine.places.some(unchecked)) p.push(t("Patch list missing"));
  if (machine.places.some(staleLists)) p.push(t("Update package lists"));
  return p.map((x) => `<span class="et warn">${x}</span>`).join(" ") || "—";
}
function reportOf(e) {
  const a = agentOf(e);
  if (!a || !(a.notices.length || a.uncatalogued.length)) return "";
  return `<section class="panel"><h2>${t("From the last report")}</h2>${a.notices.length ? `<ul class="notices">${a.notices.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}${a.uncatalogued.length ? `<details><summary>${t("{n} program or Docker image is not in the lists, and is not assessed|{n} programs or Docker images are not in the lists, and are not assessed", { n: a.uncatalogued.length })}</summary><p>${list(a.uncatalogued)}</p></details>` : ""}</section>`;
}
// What is pending on the host being shown. While it arrives, what was known of the same one stays.
let atHost = {};
function findingsOfHost(host) {
  if (atHost.S !== S || atHost.host !== host) {
    const now = (atHost = { S, host, rows: atHost.host === host ? atHost.rows : null });
    ask(`${reading("host")}?${new URLSearchParams({ host })}`).then(({ rows }) => { now.rows = rows; }, (e) => { now.rows ??= []; now.error = e.message; }).then(() => {
      if (atHost !== now) return;
      if (now.error) notify(now.error);
      if (path().s === "hosts" && path().q.host === host) { if (busy()) painted = null; else paint(true); }
    });
  }
  return atHost.rows;
}
// What to do on a host, the most urgent first. The texts are safe HTML.
function stepsOf(machine, hs) {
  const sys = [], prods = {}, worst = (xs) => Math.min(...xs.map((h) => h.priority)), solves = (xs) => t("It fixes {n} vulnerability.|It fixes {n} vulnerabilities.", { n: uniques(xs) });
  // Those with the most vulnerabilities, first.
  const names = (xs) => {
    const n = {}; for (const h of xs) n[h.product] = (n[h.product] || 0) + 1;
    return cutList(Object.keys(n).sort((a, b) => n[b] - n[a]), 4);
  };
  for (const l of machine.places) {
    const theirs = hs.filter((h) => h.kind === "pkg" && h.component === l.place), by = (a) => theirs.filter((h) => h.action === a), packages = (xs) => new Set(xs.map((h) => h.product)).size;
    const patches = by("update"), reboot = by("reboot"), pro = by("pro"), loose = by("loose"), inside = l.place !== machine.host, place = l.place;
    if (patches.length) sys.push({ p: worst(patches), what: isWindows(l) ? t("Install the Windows updates") : inside ? t("Install the patches of {n} package in {place}|Install the patches of {n} packages in {place}", { n: packages(patches), place }) : t("Install the patches of {n} package|Install the patches of {n} packages", { n: packages(patches) }), why: solves(patches) + (l.auto ? " " + t("Automatic patches are turned on and usually install themselves within a day or two. To avoid waiting:") : ""), command: isWindows(l) ? "" : "sudo apt update && sudo apt upgrade" });
    else if (!isWindows(l) && staleLists(l)) sys.push({ what: inside ? t("Update the package lists in {place}", { place }) : t("Update the package lists"), why: t("They are {n} day old: the host does not find out about new patches.|They are {n} days old: the host does not find out about new patches.", { n: daysOf(l.lists) }), command: "sudo apt update" });
    if (l.reboot || reboot.length) sys.push({ p: reboot.length ? worst(reboot) : 0, like: patches.length ? worst(patches) : 0, what: inside ? t("Restart {place}", { place }) : t("Restart"), why: (reboot.length ? `${solves(reboot)} ${t("The new kernel is already installed, but it is not in use yet.")}` : t("There are updates already installed that only take effect after a restart.")) + (patches.length ? " " + t("It is best done after installing the patches, so you restart only once.") : "") });
    if (loose.length) sys.push({ p: worst(loose), what: inside ? t("Remove {n} old leftover in {place}|Remove {n} old leftovers in {place}", { n: packages(loose), place }) : t("Remove {n} old leftover|Remove {n} old leftovers", { n: packages(loose) }), why: `${t("They were left by an earlier version and no longer receive patches.")} ${solves(loose)} ${t("This command shows what would be removed, without touching anything:")}`, command: "apt autoremove --dry-run" });
    if (pro.length) sys.push({ p: worst(pro), what: inside ? t("Decide on {n} Ubuntu Pro package in {place}|Decide on {n} Ubuntu Pro packages in {place}", { n: packages(pro), place }) : t("Decide on {n} Ubuntu Pro package|Decide on {n} Ubuntu Pro packages", { n: packages(pro) }), why: `${names(pro)}. ${t("There is {n} vulnerability with a patch that Ubuntu only delivers with that subscription. Without it, you can remove what you do not use or accept the risk.|There are {n} vulnerabilities with a patch that Ubuntu only delivers with that subscription. Without it, you can remove what you do not use or accept the risk.", { n: uniques(pro) })}` });
  }
  for (const h of hs) if (h.kind === "product") (prods[`${h.product}|${h.version}|${h.exposure}`] ??= []).push(h);
  const products = Object.values(prods).map((xs) => {
    const h = xs[0], g = S.groups.find((x) => x.kind === "product" && x.product === h.product && x.version === h.version && x.exposure === h.exposure);
    return { p: worst(xs), what: `${esc(displayName(h.product))} ${esc(h.version)}`, why: `${g ? target(g) + ". " : ""}${t("It has {n} vulnerability.|It has {n} vulnerabilities.", { n: uniques(xs) })}`, view: href("vulnerabilities", { product: h.product, host: machine.host }) };
  });
  // By priority, so that the labels and the order say the same. On a tie, the system first and in its own order.
  const at = (x) => x.p || x.like || 9;
  return [...sys, ...products].sort((a, b) => at(a) - at(b));
}
function stepsPanel(machine, hs) {
  const steps = stepsOf(machine, hs), li = (x) => `<li>${x.p ? P(x.p) : ""}<span class="what">${x.what}</span><small>${x.why}</small>${x.command ? `<pre><code>${esc(x.command)}</code></pre>` : ""}${x.view ? `<span><a href="${x.view}">${t("See the vulnerabilities")}</a></span>` : ""}</li>`;
  if (!steps.length) return `<section class="panel"><h2>${t("What to do")}</h2><p>${(S.sources.nvd.time || disabled("nvd")) && !machine.places.some(unchecked) ? t("Nothing pending on this host.") : t("There is not enough data to assess it yet.")}</p></section>`;
  const urgent = uniques(hs.filter((h) => h.priority <= 3)), total = uniques(hs);
  return `<section class="panel"><h2>${t("What to do")}</h2><p class="sub">${urgent ? t("{n} urgent vulnerability, out of {total} in total.|{n} urgent vulnerabilities, out of {total} in total.", { n: urgent, total }) : t("Nothing urgent, out of {total} in total.", { total })} <a href="${href("vulnerabilities", { host: machine.host })}">${t("See them in the list")}</a></p>
<ol class="plan">${steps.slice(0, 5).map(li).join("")}</ol>${steps.length > 5 ? `<details><summary>${t("See {n} more step|See {n} more steps", { n: steps.length - 5 })}</summary><ol class="plan">${steps.slice(5).map(li).join("")}</ol></details>` : ""}</section>`;
}
function hostCard(machine) {
  const hs = findingsOfHost(machine.host);
  if (!hs) return `<h1>${esc(machine.host)}</h1><p class="empty" role="status">${t("Loading…")}</p>`;
  const inv = productsOf(machine.host).filter((i) => !S.systems.includes(i.product));
  const f = machine.card, mac = macOf(machine.host);
  const noSupport = S.support.filter((s) => (s.expired || expiringSoon(s)) && productsOf(machine.host).some((i) => i.product === s.product && i.component === s.component));
  const place = (l) => {
    const g = {};
    for (const h of hs.filter((x) => x.kind === "pkg" && x.component === l.place)) {
      const x = (g[`${h.action}|${h.product}`] ??= { action: h.action, name: h.product, version: h.version, fixed: h.fixed, p: 9, cves: new Set() });
      x.cves.add(h.cve); x.p = Math.min(x.p, h.priority); if (compare(h.fixed, x.fixed) > 0) x.fixed = h.fixed;
    }
    const order = Object.keys(ACTION), ps = Object.values(g).sort((a, b) => order.indexOf(a.action) - order.indexOf(b.action) || a.p - b.p || b.cves.size - a.cves.size);
    const about = isWindows(l) ? [t("Build {build}", { build: l.build })] : [t("{n} package|{n} packages", { n: l.packages }), l.kernel ? t("kernel {version}", { version: l.kernel }) : "", l.auto ? t("automatic patches turned on") : t("automatic patches turned off")];
    return `<section class="panel"><h2>${l.place === machine.host ? t("System") : esc(l.place)}: ${system(l)}</h2>
<p class="sub">${[...about, t("read on {date}", { date: date(l.seen) })].filter(Boolean).join(" · ")}</p>
${l.reboot ? `<p class="note"><b>${t("It needs a restart.")}</b> ${l.reason ? t("Requested by: {reason}. Until then, open programs may keep using the previous version.", { reason: l.reason }) : isWindows(l) ? t("Windows has updates waiting for the restart.") : t("There is a newer kernel installed than the one running.")}</p>` : ""}
${staleLists(l) ? `<p class="note"><b>${t("The apt lists are {n} day old.|The apt lists are {n} days old.", { n: daysOf(l.lists) })}</b> ${t("Without <code>apt update</code>, the host does not find out that there are new patches.")}</p>` : ""}
${ps.length ? table([t("Priority"), t("Package"), t("Installed"), t("Fixed in"), t("Vulnerabilities"), t("What to do")], ps.map((x) => [P(x.p), `<b>${esc(x.name)}</b>${x.action === "loose" ? `<small>${list(l.loose[x.name] || [])}</small>` : ""}`, `<code>${esc(x.version)}</code>`, `<code>${esc(x.fixed)}</code>`, `<a href="${href("vulnerabilities", { place: l.place, product: x.name })}">${num(x.cves.size)}</a>`, label(ACTION, x.action)])) : unchecked(l) ? `<p class="note"><b>${t("The patches of this system have not been checked yet.")}</b> ${S.task.active ? t("The lists are being downloaded.") : t("Its list is missing.")} <a href="#sources">${t("See the sources")}</a></p>` : `<p>${isWindows(l) ? t("It has all the Windows patches published in recent months.") : t("It has all the security patches published for its packages.")}</p>`}
${ps.some((x) => x.action === "pro") ? `<p class="sub">${t("Ubuntu publishes these patches only for hosts with an Ubuntu Pro subscription.")}</p>` : ""}
${ps.some((x) => x.action === "loose") ? `<p class="sub">${t("Leftovers usually remain after moving to a new version of the system. <code>apt autoremove --dry-run</code> shows which ones can be removed, without touching anything.")}</p>` : ""}
${l.added.length ? `<details><summary>${t("{n} package has a new version, security-related or not|{n} packages have a new version, security-related or not", { n: l.added.length })}</summary><p><code>${list(l.added)}</code></p></details>` : ""}</section>`;
  };
  const a = agentOf(machine.host);
  return `<p><a href="#hosts">${t("All hosts")}</a></p><h1>${esc(machine.host)}</h1>
<p class="sub">${[machine.places.filter((l) => l.place === machine.host).map(system).join("") || mac, a?.seen ? t("last report {when}", { when: moment(a.seen) }) : ""].filter(Boolean).join(" · ")}</p>
<div class="two">${stepsPanel(machine, hs)}
<section class="panel"><h2>${t("Host details")}</h2><p class="sub">${t("Optional. Importance changes the priorities; the rest is for you.")}</p><form id="f-host"><label for="m-importance">${t("Importance")}<select id="m-importance" name="importance">${Object.keys(IMPORTANCE).map((k) => `<option value="${k}"${k === f.importance ? " selected" : ""}>${label(IMPORTANCE, k)}</option>`).join("")}</select><small>${t("High raises the priority one step. Low lowers it one, except what is already exploited.")}</small></label>${environmentField("m-env", environmentOf(machine))}
<label for="m-owner">${t("Owner")}<input id="m-owner" name="owner" maxlength="100" value="${esc(f.owner)}"></label><label for="m-note">${t("Note")}<textarea id="m-note" name="note" rows="3" maxlength="500">${esc(f.note)}</textarea><small>${t("Up to 500 characters. Do not write passwords.")}</small></label>
<div class="footer"><button class="primary">${t("Save")}</button></div></form></section></div>
${reportsPanel(machine.host)}
<section class="panel"><h2>${t("Programs and services")}</h2>${table([t("Priority"), t("Product"), t("Version"), t("Exposure"), t("Vulnerabilities")], inv.map((i) => {
    const x = hs.filter((h) => h.kind === "product" && h.product === i.product && h.version === i.version && h.component === i.component);
    return { x, c: [x.length ? P(Math.min(...x.map((h) => h.priority))) : "—", `<b>${esc(displayName(i.product))}</b><small>${esc(i.component)}</small>`, `${esc(i.version)}${newOf(i)}`, label(EXPOSURE, i.exposure), x.length ? `<a href="${href("vulnerabilities", { product: i.product, place: i.component })}">${num(uniques(x))}</a>` : noVulns(i)] };
  }).sort((x, y) => y.x.length - x.x.length).map((x) => x.c))}
${noSupport.length ? `<h3>${t("End of support")}</h3><ul class="notices">${noSupport.map((s) => `<li>${s.base ? t("{system}, inside the {name} container", { system: s.base, name: displayName(s.product) }) : `${esc(displayName(s.product))} ${esc(s.version)}`}: ${supportText(s)}${s.upgrade && s.expired && !s.base ? `. ${t("It is best to move to {version}", { version: s.upgrade })}` : ""}</li>`).join("")}</ul>` : ""}</section>
${machine.places.map(place).join("") || `<section class="panel"><h2>${t("System")}</h2><p class="sub">${mac ? t("{system}. Its vulnerabilities and those of the programs are above, in «Programs and services».", { system: raw(mac) }) : t("The packages of this host are not known yet. They are read when you connect it, from Hosts.")}</p></section>`}${fixedPanel(machine.host)}${reportOf(machine.host)}`;
}
