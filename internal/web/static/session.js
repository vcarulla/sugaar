"use strict";
// Signing in, the password and the languages.
const PROGRAM = { version: "", build: "" };
const HOME = "https://github.com/vcarulla/sugaar";
// Whoever asks for help, or reports something wrong, has to be able to say which one it is.
const programText = () => `Sugaar ${esc(PROGRAM.version)}${PROGRAM.build ? ` · ${t("build {id}", { id: PROGRAM.build })}` : ""}`;
async function signIn() {
  const fresh = await ask("/api/state");
  if (stale) return reload();
  S = fresh;
  // The account's language wins over the one used to sign in.
  if ((S.language || "") !== language.code) await useLanguage(S.language || undefined);
  document.body.classList.remove("signed-out");
  $("#account").textContent = S.user;
  $("#program").innerHTML = `<a href="#about">${programText()}</a>`;
  paint(); poll();
}
const languageOptions = (chosen) => languages.map((l) => `<option value="${esc(l.code)}" lang="${esc(l.code)}"${l.code === chosen ? " selected" : ""}>${esc(l.name)}</option>`).join("");
function signInPage(first, code = "") {
  clearTimeout(pollTimer); cloudObserver.disconnect(); curveObserver.disconnect();
  for (const d of document.querySelectorAll("dialog[open]")) d.close();
  document.body.classList.add("signed-out"); document.title = "Sugaar"; $("#progress").hidden = true;
  $("#program").replaceChildren();
  const choice = languages.length > 1 ? `<label for="p-l">${t("Language")}<select id="p-l">${languageOptions(language.code)}</select></label>` : "";
  $("#main").innerHTML = first && !code ? `<div class="gate" id="gate"><h1>${t("The first user has not been created yet")}</h1><p>${t("Open Sugaar again from its icon. If you started it in a terminal, open the full address it showed: it ends in <code>#signup=…</code>")}</p>${choice}</div>`
    : `<form class="gate" id="gate"><p class="tagline"><img src="/logo.svg" alt="SUGAAR" width="300" height="90"><span><span lang="eu">Ekaitzaren aurretik</span> <small>${t("(eu.) Before the storm.")}</small></span><small>${t("System for Unified Gathering and Analysis of Asset Risks")}</small><small>${programText()}</small></p><h1>${first ? t("Create the first user") : t("Sign in")}</h1>${first ? `<p class="sub">${t("With this user you will manage Sugaar on this computer.")}</p>` : ""}
<label for="p-u">${t("User")}<input id="p-u" name="user" autocomplete="username" required maxlength="64" autocapitalize="none" spellcheck="false"></label>
<label for="p-c">${t("Password")}<input id="p-c" name="password" type="password" autocomplete="${first ? "new-password" : "current-password"}" required${first ? ' minlength="12"' : ""}>${first ? `<small>${t("At least 12 characters. There is no way to recover it: keep it in a password manager.")}</small>` : ""}</label>
${first ? `<label for="p-r">${t("Repeat the password")}<input id="p-r" name="repeat" type="password" autocomplete="new-password" required></label>` : ""}
<p class="error" role="alert" hidden></p><button class="primary">${first ? t("Create and sign in") : t("Sign in")}</button>${choice}</form>`;
  const f = $("#gate"), select = $("#p-l");
  if (select) select.onchange = async () => {
    localStorage.setItem(LANGUAGE_KEY, select.value);
    await useLanguage(select.value);
    if (!f.isConnected) return; // signed in meanwhile
    const before = [...f.querySelectorAll("input")].map((x) => [x.id, x.value]);
    signInPage(first, code);
    for (const [id, v] of before) document.getElementById(id).value = v;
    $("#p-l")?.focus();
  };
  if (!$("#p-u")) return;
  $("#p-u").focus();
  f.onsubmit = async (e) => {
    e.preventDefault();
    const d = Object.fromEntries(new FormData(f)), err = $(".error", f), b = $("button", f);
    err.hidden = true;
    try {
      if (first && d.password !== d.repeat) throw new Error(txt("The passwords do not match."));
      b.disabled = true;
      localStorage.setItem(TOKEN_KEY, (await ask(first ? "/api/signup" : "/api/login", { code, user: d.user, password: d.password })).token);
      if (first) history.replaceState(null, "", "#summary");
      await signIn();
    } catch (x) { err.textContent = x.message; err.hidden = false; b.disabled = false; }
  };
}
async function signOut() {
  try { await ask("/api/logout", {}); } finally { localStorage.removeItem(TOKEN_KEY); S = undefined; location.reload(); }
}
// It is not only this page: the program ends.
async function quit() {
  try { await ask("/api/quit", {}); } catch (e) { return notify(e.message); }
  closedPage(t("Sugaar is closed"), t("It no longer updates the lists or receives reports. Open it again from its icon or from the terminal. You can close this tab."));
}
function changePassword() {
  dialog(t("Change password"), `<label for="k-a">${t("Current password")}<input id="k-a" name="current" type="password" autocomplete="current-password" required></label>
<label for="k-n">${t("New password")}<input id="k-n" name="new" type="password" autocomplete="new-password" minlength="12" required><small>${t("At least 12 characters.")}</small></label>
<label for="k-r">${t("Repeat the password")}<input id="k-r" name="repeat" type="password" autocomplete="new-password" required></label>`, t("Change"), async (d) => {
    if (d.new !== d.repeat) throw new Error(txt("The passwords do not match."));
    await ask("/api/password", { current: d.current, new: d.new });
    notify(txt("Password changed. The other sessions were closed."));
  });
}

// --- language ---
// With a code, even an empty one, the language is read again: the file may have changed.
const reloadLanguage = () => useLanguage(S.language || localStorage.getItem(LANGUAGE_KEY) || "");
function editLanguage() {
  dialog(t("Language"), `<label for="y-code">${t("Show Sugaar in")}<select id="y-code" name="code"><option value="">${t("Same as the browser")}</option>${languageOptions(S.language)}</select><small>${t("It is saved for your user.")}</small></label>`, t("Save"), async ({ code }) => {
    S = await ask("/api/language", { code });
    // The sign-in page follows the choice too.
    if (code) localStorage.setItem(LANGUAGE_KEY, code); else localStorage.removeItem(LANGUAGE_KEY);
    await reloadLanguage();
    show(S, txt("Saved.")); poll();
  });
}
// How far a language is up to date: English always is, and says up to which version.
const languageAge = (l) => (l.translated >= l.total ? t("Up to date with Sugaar {version}", { version: languages.find((x) => x.code === "en").version })
  : [l.version ? t("Made for Sugaar {version}", { version: l.version }) : t("It does not say which version it was made for"), t("{n} text missing|{n} texts missing", { n: l.total - l.translated })].join(" · "));
function manageLanguages(done = "") {
  const e = $("#editor");
  const row = (l, about, buttons) => [`<b lang="${esc(l.code)}">${esc(l.name)}</b><small>${esc(l.code)} · ${about}</small><small>${languageAge(l)}</small>`, t("{n} of {total} text|{n} of {total} texts", { n: l.translated, total: l.total }), `<div class="footer">${buttons}</div>`];
  e.innerHTML = `<h2>${t("Languages")}</h2>
${table([t("Language"), t("Translated"), ""], [...languages.map((l) => row(l, l.custom ? t("Added") : t("Default"), `<button type="button" data-get="${esc(l.code)}" aria-label="${t("Download {name}", { name: l.name })}">${t("Download")}</button>${l.custom ? `<button type="button" data-forget="${esc(l.code)}">${t("Remove")}</button>` : ""}`)),
    ...S.settings.languages.map((l) => row(l, t("Comes with Sugaar, not added"), `<button type="button" class="primary" data-include="${esc(l.code)}" aria-label="${t("Add {name}", { name: l.name })}">${t("Add")}</button>`))])}
<h3>${t("Another language")}</h3><p class="sub">${t("Each file says the version of Sugaar it was made for. A downloaded one already has every text of this version: the missing ones are empty. Open it or the template, write each translation next to its English text and add the file here. What is missing is shown in English. Keep the words between braces, such as {example}, as they are.", { example: raw("<code>{host}</code>") })}</p>
<label for="y-file">${t("Add a language file")}<input id="y-file" type="file" accept=".json,application/json"></label><div class="toolbar"><button type="button" data-get="template">${t("Download template")}</button></div>
<p class="note" id="y-done" role="status"${done ? "" : " hidden"}>${esc(done)}</p><p class="error" role="alert" hidden></p><div class="footer"><button type="button" class="primary" data-close>${t("Done")}</button></div>`;
  const err = $(".error", e), trying = async (b, f) => {
    b.disabled = true; err.hidden = true; $("#y-done").hidden = true;
    try { await f(); } catch (x) { err.textContent = x.message; err.hidden = false; err.scrollIntoView({ block: "nearest" }); }
    b.disabled = false;
  };
  for (const b of e.querySelectorAll("[data-get]")) b.onclick = () => trying(b, async () => {
    const { get } = b.dataset, x = await ask(`/api/languages/${get === "template" ? get : `${encodeURIComponent(get)}/file`}`);
    saveFile(`sugaar-${x.version}-language-${get}.json`, "application/json", JSON.stringify(x, null, 1));
  });
  // Afterwards everything is painted again: the language in use may be the one that changed.
  const again = async (message) => { S = await ask("/api/state"); await reloadLanguage(); paint(); poll(); manageLanguages(message()); };
  for (const b of e.querySelectorAll("[data-include]")) b.onclick = () => trying(b, async () => { await ask("/api/languages/include", { code: b.dataset.include }); await again(() => txt("Language added.")); });
  for (const b of e.querySelectorAll("[data-forget]")) b.onclick = () => {
    if (sure(b, txt("Click again to remove"))) trying(b, async () => { await ask("/api/languages/remove", { code: b.dataset.forget }); await again(() => txt("Language removed.")); });
  };
  $("#y-file").onchange = (ev) => {
    const a = ev.target.files[0]; if (!a) return;
    trying(ev.target, async () => {
      const r = await ask("/api/languages", { text: await readText(a) });
      await again(() => [txt("{name}: {n} of {total} text translated.|{name}: {n} of {total} texts translated.", { name: r.name, n: r.translated, total: r.total }),
        r.unknown ? txt("{n} text is not from this version of Sugaar and was left out.|{n} texts are not from this version of Sugaar and were left out.", { n: r.unknown }) : ""].filter(Boolean).join(" "));
    });
    ev.target.value = "";
  };
  if (!e.open) e.showModal();
}
