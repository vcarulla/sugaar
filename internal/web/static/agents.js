"use strict";
// Adding hosts: this computer, others that report on their own, and their codes.
const hostOptions = () => `<div class="options">
<section><h2>${t("This computer")}</h2><p>${t("Sugaar checks it now and shows you what it found before saving anything.")}</p><button class="primary" data-add="present">${t("Check this computer")}</button></section>
<section><h2>${t("Another host")}</h2><p>${t("You install Sugaar on that host with a code, and from there it reports only its versions. Linux, Windows or Mac.")}</p><button data-add="other">${t("Connect another host")}</button></section>
<section><h2>${t("Add it by hand")}</h2><p>${t("For routers, printers or anything that cannot be read automatically. Also from a spreadsheet.")}</p><div class="toolbar"><button data-inv="new">${t("Add a product")}</button><button id="import">${t("Import a CSV")}</button></div></section></div>`;
function addHost(which) {
  if (which === "present") return reviewThis();
  if (which === "other") return connect();
  const e = $("#editor");
  e.innerHTML = `<h2>${t("Add a host")}</h2>${hostOptions()}<div class="footer"><button type="button" data-close>${t("Cancel")}</button></div>`;
  if (!e.open) e.showModal();
}
// Hosts that called looking for another Sugaar. Which host each one is was not proven: only the address is said.
function strangersNote() {
  const xs = S.agents.strangers; if (!xs.length) return "";
  const list = xs.slice(0, 5).map((x) => `${x.address} (${moment(x.time)})`).join(", ");
  return `<p class="note warn"><b>${t("{n} host tried to report, but its agent is looking for another Sugaar.|{n} hosts tried to report, but their agents are looking for another Sugaar.", { n: xs.length })}</b> ${xs.length > 5 ? t("{list} and {n} more.", { list, n: xs.length - 5 }) : `${esc(list)}.`} ${t("It sent no data. If you recognize the address, reinstall its agent with a new code. This also happens if this Sugaar was installed again or the host was off for months.")}</p>`;
}
function agentsPanel() {
  const g = S.agents;
  if (!g.list.length && !g.invitations.length && !g.port && !g.problem) return "";
  const notices = (a) => [...(a.previous ? [t("It uses an earlier agent, which does not renew its identity. Copy the new program and reinstall it with «New code».")] : []), ...(a.seen && !a.local && !a.listens && !a.previous ? [t("Its agent is from an earlier version: update it to be able to ask it for a report.")] : []), ...a.notices.map((x) => esc(x))].join("<br>") || "—";
  return `<section class="panel"><h2>${t("Connected hosts")}</h2>
${g.problem ? `<p class="error">${esc(g.problem)}</p>` : ""}<p class="sub">${g.list.every((a) => a.local) && !g.invitations.length && !g.port ? reviewText() : g.port ? t("Hosts report to this computer through port {port}, encrypted and only from private networks. If Sugaar is closed, they try again.", { port: String(g.port) }) : t("Reports are paused: the port is closed and the data of the hosts is not updated.")}</p>${strangersNote()}
${table([t("Host"), t("Last report"), t("Agent"), t("Notices"), ""], [...g.list.map((a) => [`<b>${hostLink(a.host)}</b>`, lastReport(a.host), a.local ? t("This computer") : a.program ? `${esc(a.program)}<small>${esc(a.platform)}</small>${a.renewed ? `<small>${t("Identity from {date}", { date: date(a.renewed.slice(0, 10)) })}</small>` : ""}` : "—", notices(a), `<div class="footer">${a.local ? `<button data-add="present">${t("Check now")}</button>` : `${askButton(a)}<button data-reconnect="${esc(a.host)}">${t("New code")}</button>`}<button data-remove="${esc(a.host)}">${t("Disconnect")}</button></div>`]),
    ...g.invitations.filter((i) => !agentOf(i.host)).map((i) => [`<b>${esc(i.host)}</b>`, waiting(i), "—", expired(i) ? t("It expired on {when} without being used. Create a new one.", { when: whenAt(i.expires) }) : t("The code expires on {when}", { when: whenAt(i.expires) }), `<div class="footer"><button data-reconnect="${esc(i.host)}">${t("New code")}</button><button data-remove="${esc(i.host)}">${expired(i) ? t("Remove") : t("Cancel the code")}</button></div>`])])}
${g.port ? `<details><summary>${t("Pause the reports of all hosts")}</summary><p>${t("It closes port {port} of this computer: no host can report until you open it again. The agents stay installed and do not have to be connected again. It is useful, for example, if you are going to use this computer on a network that is not yours.", { port: String(g.port) })}</p><button id="close-network">${t("Pause")}</button></details>` : g.list.some((a) => !a.local) ? `<div class="toolbar"><button class="primary" id="open-network">${t("Receive reports again")}</button></div>` : ""}</section>`;
}

// --- a code for another host ---
// In the window with the code: tells whether the host has connected.
function conn() {
  const x = $("#g-state"); if (!x) return;
  const host = x.dataset.host, inv = invitationOf(host), a = agentOf(host);
  $("#g-strangers").innerHTML = inv && !expired(inv) ? strangersNote() : "";
  x.innerHTML = inv ? (expired(inv) ? t("<b>The code expired.</b> Create a new one.") : t("Waiting for {host} to connect…", { host }))
    : a?.seen ? t("<b>{host} connected and has already reported.</b> You can close this window.", { host }) : a ? t("<b>{host} connected.</b> Its first report is still missing…", { host }) : t("The code is no longer valid.");
}
// While its window is open, a code that expires is replaced by another. Not forever: someone may have left it open.
const MAX_CODES = 6;
function countDown(request, seconds) {
  const e = $("#editor"), x = $("#g-count"), changed = $("#g-changed");
  let ends = Date.now() + seconds * 1000, codes = 1, working = false;
  const tell = (text) => { changed.textContent = text; changed.hidden = false; };
  const another = async (path) => {
    working = true;
    try {
      const n = await ask(path, request), fresh = await ask("/api/refresh");
      if (!x.isConnected) return;
      $("#g-c").value = n.code; ends = Date.now() + n.seconds * 1000; S = fresh; conn();
      tell(txt("The code expired and this is a new one. If you had copied the previous one, copy it again."));
    } catch (err) {
      // It may have just connected: the state tells.
      const fresh = await ask("/api/refresh").catch(() => null);
      if (!x.isConnected) return;
      if (fresh) { S = fresh; conn(); }
      if (invitationOf(request.host) || !agentOf(request.host)) { codes = MAX_CODES; tell(err.message); }
    } finally { working = false; }
  };
  const tick = () => {
    if (!x.isConnected || !e.open) return clearInterval(timer);
    if (working) return;
    if (!invitationOf(request.host)) { x.textContent = ""; changed.hidden = true; $("#g-copy").disabled = true; return clearInterval(timer); }
    const left = Math.max(0, Math.ceil((ends - Date.now()) / 1000));
    if (left) { x.textContent = txt("It expires in {time}", { time: `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}` }); return; }
    if (codes < MAX_CODES) { codes++; another("/api/agents/invite/renew"); return; }
    if ($("#g-again")) return;
    x.innerHTML = `<button type="button" id="g-again">${t("Create another code")}</button>`;
    $("#g-again").onclick = () => { x.textContent = ""; codes = 1; another("/api/agents/invite"); };
  };
  const timer = setInterval(tick, 1000);
  tick();
}
function connect(host = "") {
  const g = S.agents;
  dialog(t("Connect another host"), `<p class="sub">${t("The agent is this same program installed on the other host. It reports versions every so often, and the only thing it can be asked is to do it now.")}</p>
${withList(`<label for="g-e">${t("Host name")}<input id="g-e" name="host" required maxlength="100" value="${esc(host)}"><small>${t("If it is already in the inventory, choose it from the list so as not to duplicate it.")}</small></label>`)}
${environmentField("g-a", environmentOf(machineOf(host)))}
${withList(`<label for="g-d">${t("Address of this computer on the network")}<input id="g-d" name="address" required maxlength="250" value="${esc(g.addresses[0] || "")}"><small>${t("It is best if it never changes. It can be a name.")}</small></label>`)}
<label for="g-p">${t("Port")}<input id="g-p" name="port" type="number" min="1024" max="65535" required value="${g.port || g.default_port}"${g.port ? " readonly" : ""}><small>${g.port ? t("This computer already receives reports on this port. It is the same one for all hosts.") : t("It opens on this computer when you create the code. The firewall may ask for permission.")}</small></label>`, t("Create code"), (f) => showCode({ ...f, port: Number(f.port) }));
  suggest($("#g-e"), hostNames(), newHost); suggest($("#g-d"), g.addresses, (x) => t("Use <b>{name}</b>", { name: x }));
}
// Creates the code and leaves it on screen until it is used.
async function showCode(request) {
  const first = await ask("/api/agents/invite", request);
  $("#editor").innerHTML = `<h2>${t("Code for {host}", { host: request.host })}</h2><p class="sub">${t("It works only once. Anyone who has it can connect as this host: do not publish it.")}</p>
<label for="g-c">${t("Code")}<textarea id="g-c" rows="4" readonly>${esc(first.code)}</textarea></label><div class="toolbar"><button type="button" id="g-copy">${t("Copy code")}</button><span id="g-count" role="timer"></span></div><p class="note" id="g-changed" role="status" hidden></p><p class="note" id="g-state" role="status" data-host="${esc(request.host)}">${t("Waiting for it to connect…")}</p><div id="g-strangers" role="status"></div>
<h3>${t("On Linux")}</h3><p>${t("Copy the program to the host and run:")}</p><pre><code>sudo ./sugaar agent install</code></pre><p class="sub">${t("With <code>--docker</code> it also reads the containers. The docker group is equivalent to an administrator: add it only if you need it.")}</p>
<h3>${t("On a Mac")}</h3><p>${t("Without <code>sudo</code>, with the account that uses the computer:")}</p><pre><code>./sugaar agent install</code></pre>
<h3>${t("On Windows")}</h3><p>${t("In a terminal opened as administrator:")}</p><pre><code>.\\sugaar.exe agent install</code></pre><p class="sub">${t("With <code>--user-programs</code> it also reads what each person installed only for them, such as Visual Studio Code usually is. It gives the service permission to read those lists, and nothing else.")}</p>
<p class="sub">${t("The program asks for the code. Before that, <code>sugaar agent show</code> shows what will be reported.")}</p><div class="footer"><button type="button" class="primary" data-close>${t("Done")}</button></div>`;
  $("#g-copy").onclick = async () => { await navigator.clipboard.writeText($("#g-c").value); $("#g-changed").hidden = true; notify(txt("Code copied.")); };
  S = await ask("/api/state"); paint(); conn(); countDown(request, first.seconds);
}

// --- this computer ---
const reviewText = () => (S.settings.review.mode === "auto" ? t("This computer is checked when Sugaar opens, and after that {every}.", { every: everyText(S.settings.reports) }) : S.settings.review.mode === "manual" ? t("This computer is checked only when you ask.") : t("This computer is checked on the schedule chosen on its page."));
const GROUPS = [[m("System"), (o) => o === "os"], [m("Applications"), (o) => /^(app|win)\//.test(o)], ["Homebrew", (o) => o.startsWith("brew/")], [m("Docker containers"), (o) => o.startsWith("docker/")], [m("Other programs"), () => true]];
async function reviewThis() {
  const e = $("#editor");
  e.innerHTML = `<h2>${t("Checking this computer")}</h2><p class="sub" role="status">${t("Looking at what is installed. It takes a few seconds.")}</p><div class="footer"><button type="button" data-close>${t("Cancel")}</button></div>`;
  if (!e.open) e.showModal();
  const expected = e.firstChild;
  let r;
  try { r = await ask("/api/local/review", {}); } catch (x) {
    if (e.firstChild === expected) $("[role=status]", e).textContent = x.message;
    return;
  }
  if (!e.open || e.firstChild !== expected) return; // it was closed or something else was opened
  let left = r.products;
  const groups = GROUPS.map(([title, belongs]) => { const xs = left.filter((p) => belongs(p.origin)); left = left.filter((p) => !belongs(p.origin)); return [title, xs.sort((a, b) => (a.title || a.name).localeCompare(b.title || b.name, locale))]; }).filter(([, xs]) => xs.length);
  const row = (p) => `<label class="checkbox"><input type="checkbox" value="${esc(p.origin)}"${p.skipped ? "" : " checked"}><span><b>${esc(p.title || p.name)}</b> ${p.version ? esc(p.version) : t("unknown version")}${p.origin.endsWith("#user") ? ` <small>${t("In your applications folder")}</small>` : ""}${p.title && p.name.toLowerCase() !== p.title.toLowerCase() ? `<small>${t("In the lists: {name}", { name: p.name })}</small>` : ""}</span></label>`;
  const f = dialog(t("This is what I found on this computer"), `<p class="sub">${t("Nothing has been saved yet. Uncheck what you do not want to watch.")}</p>
<label for="l-n">${t("Host name")}<input id="l-n" name="host" required maxlength="100" value="${esc(r.host)}"${r.saved ? " readonly" : ""}></label>
${environmentField("l-a", environmentOf(machineOf(r.host)))}
${r.has_list || !r.uncatalogued.length ? "" : `<p class="note">${t("<b>Some programs are still to be recognized.</b> The list they are compared with has not been downloaded yet. If you save now, they are added on their own once it is.")}</p>`}
${r.windows ? `<p class="note">${t("Apps from the Microsoft Store and games are not in this list: Sugaar does not read them. If one matters to you, add it by hand in Inventory.")}</p>` : r.packages ? `<p>${t("Also {n} system package, compared with the published patches.|Also {n} system packages, compared with the published patches.", { n: r.packages })}</p>` : ""}
<div class="found">${groups.map(([title, xs]) => `<details${xs.length <= 12 || title === "Applications" ? " open" : ""}><summary>${t(title)}: <span class="n"></span></summary>${xs.length > 1 ? '<button type="button" class="link" data-all></button>' : ""}${xs.map(row).join("")}</details>`).join("")}
${r.uncatalogued.length ? `<details><summary>${r.has_list ? t("Not in the lists") : t("Not recognized yet")}: ${num(r.uncatalogued.length)}</summary><p class="sub">${r.has_list ? t("Nobody published vulnerabilities under those names, or it is not certain that they are the same program. They are not assessed. If one matters to you, you can add it by hand.") : t("They are looked up when the download finishes.")}</p><p class="length">${list(r.uncatalogued)}</p></details>` : ""}</div>
${r.notices.length ? `<ul class="notices">${r.notices.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}`, t("Save and watch"), async ({ host, environment }) => {
    const b = $("button.primary", f);
    b.textContent = txt("Saving…");
    try {
      show(await ask("/api/local/save", { host, environment, skip: [...f.querySelectorAll(".found input:not(:checked)")].map((c) => c.value) }), txt("Done: this computer is now being watched."));
    } finally { b.textContent = txt("Save and watch"); }
    poll(); complete();
  });
  const count = () => { for (const g of f.querySelectorAll(".found details")) {
    const cs = [...g.querySelectorAll("input")], n = cs.filter((c) => c.checked).length, b = $("[data-all]", g);
    if (!cs.length) continue;
    $(".n", g).textContent = n === cs.length ? num(n) : txt("{shown} of {total}", { shown: n, total: cs.length });
    if (b) { b.textContent = n ? txt("Uncheck all") : txt("Check all"); b.onclick = () => { for (const c of cs) c.checked = !n; count(); }; }
  } };
  count();
  $(".found", f).onchange = count;
}
