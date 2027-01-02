"use strict";
// Other versions of Sugaar: telling about a new one, installing it and restarting.
const releaseAddress = (v) => `${HOME}/releases/tag/v${esc(v)}`;
const outside = (address, text, look = "") => `<a${look} href="${address}" target="_blank" rel="noreferrer">${text}</a>`;
const programNote = (title, text, buttons = "") => `<div class="note" role="status"><p><b>${title}</b> ${text}</p>${buttons && `<div class="toolbar">${buttons}</div>`}</div>`;
function newsNote() {
  const { stage, version, error, possible } = S.program, n = S.newer;
  if (stage === "ready") return programNote(t("Sugaar {version} is installed.", { version }), t("It is used after restarting Sugaar. It takes a few seconds, and then you sign in again."), `<button class="primary" data-program="restart">${t("Restart now")}</button>`);
  if (stage === "working") return programNote(t("Updating to Sugaar {version}…", { version }), t("You can keep using the page."));
  if (!n) return "";
  const failed = stage === "failed", address = releaseAddress(n.version);
  return programNote(t("Sugaar {version} is available.", { version: n.version }),
    [n.security ? t("It fixes security problems.") : "", outside(address, t("What changed")), failed ? `<br>${t("It could not be updated: {reason}", { reason: error })}` : ""].filter(Boolean).join(" "),
    (possible ? `<button class="primary" data-program="update" data-version="${esc(n.version)}">${failed ? t("Try again") : t("Update")}</button>` : "")
      + (!possible || failed ? outside(address, t("Get it on GitHub"), ' class="button"') : "") + `<button class="link" data-dismiss="${esc(n.version)}">${t("Do not show again")}</button>`);
}
function programAction(b) {
  if (b.dataset.program === "restart") return restart(b);
  submit("/api/program/update", { version: b.dataset.version }, txt("Updating. You can keep using the page."));
}
// What is shown while there is no Sugaar to ask.
function closedPage(title, text) {
  S = undefined; clearTimeout(pollTimer);
  $("#menu").open = false;
  document.body.classList.add("signed-out"); $("#progress").hidden = true;
  $("#main").innerHTML = `<div class="gate"><h1>${title}</h1><p role="status">${text}</p></div>`;
}
async function restart(b) {
  const before = PROGRAM.version;
  b.disabled = true;
  try { await ask("/api/program/restart", {}); } catch (e) { b.disabled = false; return notify(e.message); }
  closedPage(t("Restarting Sugaar"), t("It takes a few seconds."));
  for (const end = Date.now() + 9e4; Date.now() < end;) {
    await new Promise((done) => setTimeout(done, 1000));
    const now = await fetch("/api/session").then((r) => r.json()).catch(() => null);
    if (now?.version && now.version !== before) return location.reload();
  }
  closedPage(t("Sugaar did not open again"), t("Open it from its icon. Your data is safe."));
}
