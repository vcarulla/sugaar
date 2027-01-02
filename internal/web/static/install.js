"use strict";
// How to get the agent and leave it running on the other host: one chooses, and only the commands for that appear.
const AGENT = HOME + "/releases/latest/download/sugaar-agent-"; // the address of the last one never changes
const SYSTEMS = {
  linux: {
    name: "Linux", where: m("In a terminal of that host:"),
    get: `curl -fL ${AGENT}linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').tar.gz | tar xz`,
    install: "sudo ./sugaar-agent install",
    files: [["linux-amd64.tar.gz", "Intel, AMD"], ["linux-arm64.tar.gz", "ARM"]],
    option: ["--docker", m("Also read the Docker containers"), m("It gives the agent the docker group, which is equivalent to an administrator: choose it only if you need it.")],
  },
  macos: {
    name: "macOS", where: m("In the Terminal of that Mac, without <code>sudo</code> and with the account that uses it:"),
    get: `curl -fL ${AGENT}macos.tar.gz | tar xz`,
    install: "./sugaar-agent install",
    files: [["macos.tar.gz", "macOS"]],
  },
  windows: {
    name: "Windows", where: m("In PowerShell, opened as administrator:"),
    get: `curl.exe -fLo sugaar-agent.exe "${AGENT}windows-$($env:PROCESSOR_ARCHITECTURE.ToLower()).exe"`,
    install: ".\\sugaar-agent.exe install",
    files: [["windows-amd64.exe", "Intel, AMD"], ["windows-arm64.exe", "ARM"]],
    option: ["--user-programs", m("Also read what each person installed only for them"), m("Visual Studio Code usually is, for example. It gives the agent permission to read those lists, and nothing else.")],
  },
};
// Paints the choices in e. Without a system chosen there are no commands yet.
function installGuide(e, chosen = "", extra = false) {
  const x = SYSTEMS[chosen];
  const step = (title, code) => `<li>${title}<pre><code>${esc(code)}</code></pre><button type="button" data-copy="${esc(code)}">${t("Copy")}</button></li>`;
  e.innerHTML = `<h3>${t("Install the agent on that host")}</h3><p class="sub">${t("It is a small program: you do not need the whole Sugaar there. It only reads versions and sends them here.")} <a href="${HOME}/blob/main/docs/GUIDE.md#connecting-hosts" target="_blank" rel="noopener noreferrer">${t("See the guide")}</a></p>
<div class="toolbar" role="group" aria-label="${t("System of that host")}">${Object.entries(SYSTEMS).map(([id, s]) => `<button type="button" data-system="${id}" aria-pressed="${id === chosen}">${s.name}</button>`).join("")}</div>
${!x ? "" : `${x.option ? `<label class="checkbox"><input type="checkbox" id="g-extra"${extra ? " checked" : ""}><span>${t(x.option[1])}<small>${t(x.option[2])}</small></span></label>` : ""}
<p>${t(x.where)}</p><ol class="steps">${step(t("Download the agent:"), x.get)}${step(t("Install it. It asks for the code above:"), x.install + (extra ? " " + x.option[0] : ""))}</ol>
<p class="sub">${t("If that host has no internet, download it here and copy it:")} ${x.files.map(([file, name]) => `<a href="${AGENT}${file}" rel="noreferrer">${esc(name)}</a>`).join(" · ")}</p>
<p class="sub">${t("Before installing it, you can see what it will report with <code>show</code> instead of <code>install</code>.")}</p>`}`;
  const again = (focus, ...choice) => { installGuide(e, ...choice); $(focus, e).focus(); };
  for (const b of e.querySelectorAll("[data-system]")) b.onclick = () => again(`[data-system="${b.dataset.system}"]`, b.dataset.system);
  for (const b of e.querySelectorAll("[data-copy]")) b.onclick = async () => { await navigator.clipboard.writeText(b.dataset.copy); notify(txt("Copied.")); };
  if (x?.option) $("#g-extra", e).onchange = (ev) => again("#g-extra", chosen, ev.target.checked);
}
