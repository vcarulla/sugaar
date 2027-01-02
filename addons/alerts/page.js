"use strict";
// Part of the settings of the alerts. It is loaded after the files of the page and uses what is there.
{
  const data = () => ADDONS.data("alerts");
  const LEVELS = { 1: m("Only P1"), 2: m("P1 and P2"), 3: m("P1, P2 and P3") };
  const how = (x) => [x.last ? t("Last one delivered: {date}", { date: moment(x.last) }) : "", x.waiting ? t("{n} message waiting|{n} messages waiting", { n: x.waiting }) : "",
    x.lost ? t("{n} message could not be delivered|{n} messages could not be delivered", { n: x.lost }) : "", ].filter(Boolean).join(" · ") + (x.error ? `<br><b>${t("The last attempt failed")}:</b> ${esc(x.error)}` : "");
  const off = (channel, name) => `<button type="button" data-setting="alerts:off:${channel}" aria-label="${t("Turn off {name}", { name })}">${t("Turn off")}</button>`;
  const row = (channel, name, value) => settingRow(esc(name), value || t("Not set up"), `<div class="footer"><button type="button" data-setting="alerts:${channel}" aria-label="${esc(name)}: ${value ? t("Change") : t("Set up")}">${value ? t("Change") : t("Set up")}</button>${value ? off(channel, name) : ""}</div>`, "", value ? how(data()[channel]) : "");
  const checkbox = (n, title, on, help) => `<label class="checkbox"><input type="checkbox" name="${n}"${on ? " checked" : ""}>${title}</label>${help ? `<p class="sub">${help}</p>` : ""}`;
  const secret = (n, title, saved, extra, help) => `<label for="e-${n}">${title}<input id="e-${n}" name="${n}" type="password" autocomplete="off" ${extra}${saved ? "" : " required"}><small>${saved ? t("It is already saved. Leave it empty to keep it.") : help}</small></label>`;
  ADDONS.add("alerts", {
    panel() {
      const d = data(), e = d.email, on = d.telegram || e;
      return `${on ? "" : `<p class="note">${t("Choose where they should arrive. Until then, nothing is sent.")}</p>`}
${row("telegram", "Telegram", d.telegram && t("To chat {chat}", { chat: d.telegram.chat }))}
${row("email", txt("E-mail"), e && t("To {to}, through {server}", { to: e.to.join(", "), server: e.server }))}
${on ? settingRow(t("What is told"), [`${t("Vulnerabilities")}: ${labelText(LEVELS, d.level)}`, d.hosts ? t("Hosts with problems") : "", d.lists ? t("Lists with problems") : "", d.detail ? t("With names") : t("Only how many, without names"), t("Messages in {language}", { language: languages.find((l) => l.code === d.language)?.name || "English" })].filter(Boolean).join(" · "), t("Change"), "alerts:options", t("Each thing is told once, while Sugaar is open. What was already there is not told.")) : ""}`;
    },
    actions: {
      telegram() {
        const x = data().telegram;
        edit("addons/alerts/telegram", null, "Telegram", `<ol class="steps"><li>${t("In Telegram, write to <b>@BotFather</b>, send <code>/newbot</code> and follow its steps.")}</li><li>${t("Paste here the token it gives you.")}</li><li>${t("Send any message to your new bot and press «Find my chat».")}</li></ol>
${secret("token", t("Bot token"), x, 'maxlength="120" spellcheck="false"', t("It is kept encrypted and not shown again."))}
${field("chat", t("Chat"), x?.chat || "", 'required maxlength="70" autocomplete="off" spellcheck="false" list="e-chats"')}<datalist id="e-chats"></datalist>
<div class="toolbar"><button type="button" id="e-find">${t("Find my chat")}</button></div><p class="sub" id="e-found" role="status"></p>
<p class="sub">${t("When saving, a test message is sent. If it does not arrive, nothing is saved.")}</p>`, (f) => ({ ...f, language: language.code }));
        const e = $("#editor"), b = $("#e-find", e), found = $("#e-found", e);
        b.onclick = async () => {
          b.disabled = true; found.textContent = "";
          try {
            const { chats } = await ask("/api/addons/alerts/chats", { token: $("#e-token", e).value });
            if (!found.isConnected) return;
            if (chats.length) $("#e-chat", e).value = chats[0].id;
            $("#e-chats", e).innerHTML = chats.map((c) => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join("");
            found.textContent = chats.length ? txt("Found: {name}. Check that it is yours.", { name: chats[0].name || chats[0].id }) : txt("Nobody has written to the bot yet. Send it a message and try again.");
          } catch (x) { found.textContent = x.message; }
          b.disabled = false;
        };
      },
      email() {
        const x = data().email;
        edit("addons/alerts/email", null, t("E-mail"), field("server", t("Mail server"), x?.server || "", 'required maxlength="250" autocomplete="off" spellcheck="false" placeholder="smtp.example.com"')
          + field("port", t("Port"), x?.port || 587, 'type="number" required min="1" max="65535" step="1"', t("Usually 587 or 465. The connection is always encrypted."))
          + field("account", t("Account"), x?.account || "", 'maxlength="250" autocomplete="off" spellcheck="false"', t("Leave it empty if the server does not ask for one."))
          + `<label for="e-password">${t("Password of the account")}<input id="e-password" name="password" type="password" autocomplete="off" maxlength="500"><small>${x?.account ? t("It is already saved. Leave it empty to keep it.") : t("Many providers ask for a password created for applications, not the usual one. It is kept encrypted and not shown again.")}</small></label>`
          + field("from", t("From"), x?.from || "", 'type="email" required maxlength="250" autocomplete="off"') + field("to", t("To"), x?.to.join(", ") || "", 'required maxlength="2000" autocomplete="off" spellcheck="false"', t("Up to {n} addresses, separated by commas.", { n: 10 }))
          + `<p class="sub">${t("When saving, a test message is sent. If it does not arrive, nothing is saved.")}</p>`,
          (f) => ({ ...f, port: Number(f.port), to: f.to.split(",").map((y) => y.trim()).filter(Boolean), language: language.code }));
      },
      options() {
        const d = data();
        edit("addons/alerts/options", null, t("What is told"), option("level", t("Vulnerabilities"), Object.keys(LEVELS).map((k) => [k, labelText(LEVELS, k)]), String(d.level))
          + checkbox("hosts", t("Hosts that stop reporting or report something unusual"), d.hosts) + checkbox("lists", t("Public lists that were halted or keep failing"), d.lists)
          + checkbox("detail", t("Include the names of hosts and programs"), d.detail, t("Without this, the message only says how many there are. With it, Telegram or your mail provider could read what you have and what is wrong with it."))
          + option("language", t("Language of the messages"), languages.map((l) => [l.code, l.name]), d.language),
          (f) => ({ level: Number(f.level), hosts: !!f.hosts, lists: !!f.lists, detail: !!f.detail, language: f.language }));
      },
      off(channel) { submit("/api/addons/alerts/off", { channel }, txt("Turned off.")); },
    },
  });
}
