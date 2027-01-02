# Frequently asked questions

[Leer en español](FAQ.es.md)

It grows with the questions that come up while using Sugaar.

## Getting started

**What is that text in the address after `#signup=`?**
A single-use code to create the first user. It proves that whoever opens the page is the one who started the program.
The browser does not send that part of the address to any server.

**Can it be used again?**
No. Once the first user is created, the code stops working. Automatic tests check this.

**What does Sugaar look at when it checks my computer?**
Names and versions: of the system, the programs and, if you have them, Homebrew and Docker. It does not open documents or
look at how you use the computer. It shows what it found before saving it, and none of that leaves the computer.

**Do I need to install anything on the computer where Sugaar runs?**
No. It checks itself when Sugaar opens and every six hours, like the others, or when you choose on its page. The agent is for the other hosts.

**How do I install it, and why does the computer warn me?**
With the installer for your system: it leaves Sugaar with its icon, only for you and without administrator rights. The warning
appears because the installers are not signed yet, so Windows and macOS do not know the author.

<a id="installing-on-a-mac"></a>**How do I open it on a Mac the first time?**
macOS does not let it start until you allow it. Open it from Applications, press **Done** in the warning, go to System Settings >
Privacy & Security > Security and press **Open Anyway** next to Sugaar. It is only once: updating it from its own notice does not
ask again. The file `READ FIRST` inside the installer has these steps, with a button that opens that screen.

**I closed the tab. Is Sugaar still open?**
Yes: it keeps updating the lists and receiving reports. Its icon stays next to the clock (in the menu bar on a Mac): a click
opens the page again, and the other button shows the menu. To close it for real, use Close Sugaar in that menu or in the one
with your name. Windows may keep the icon behind the arrow: drag it out to see it always. Some Linux desktops, such as GNOME,
need an extension to show it; Sugaar works the same without it.

**Can it open on its own when I turn on the computer?**
Yes, in Sugaar settings, if it is installed. It opens when you sign in, without showing the browser.

**If I update or uninstall it, do I lose my data?**
No. The program and the data are in different places. After uninstalling, it tells you which folder to delete if you do not want it.

**Which programs does it see on Windows?**
The ones in the "Installed apps" list of Windows, which it only reads. It recognizes them by name and vendor; the rest are shown apart, as not assessed.
Missing for now: Microsoft Store apps, Microsoft 365, Oracle's Java and games.

**Does the agent see what each person installed only for them on Windows?**
Only if it is installed with `--user-programs`. Without it, a notice in Hosts says that they are not checked. With it, the
installer lets the service read the list of programs of each person who is signed in at that moment: not their files, and
without making it an administrator. Windows only has that list at hand while the person is signed in. When they are not, what
was last seen stays, and a notice says so. For an account created later, install the agent again. If two people
have the same program, it appears twice, without saying whose each one is. Uninstalling removes the permission from the
accounts that are signed in; in the others it stays, for a service that no longer exists.

**Why doesn't it show the old vulnerabilities of Edge?**
The Edge before version 79 was another program with the same name, and its vulnerabilities are recorded for "all versions". With the current
Edge they are left out; the ones that say a version are always shown.

**Does it scan the network or install the patches?**
No, on purpose. Sugaar looks and tells you what goes first; installing it is up to you, with the tools you already use. Its agents
take no orders: they can only be asked to report. Whoever took control of Sugaar could not get into your hosts through them. If
either ever exists, it will be an optional add-on, turned off until you add it.

**Why isn't a spreadsheet with all the hosts enough?**
Because a loose spreadsheet with hosts and versions is a map for anyone who wants to attack. Sugaar can import it, but
keeps the data encrypted. After importing it, it is best to delete the file.

**What happens if I lose the encryption key?**
The data cannot be recovered. `sugaar key show` gives you a copy to keep away from the computer.

## Agents

**Do I need an agent on every host?**
Yes, on each one you want to report by itself. Each virtual machine counts as a host. The rest is added by hand or from a
spreadsheet.

**Do I have to install the whole Sugaar on each host?**
No. The agent is another program, `sugaar-agent`, of 3 to 9 MB depending on the system: it has neither the page nor the lists nor the database. When you
create a code, its page shows how to download and install it on Linux, macOS and Windows. The steps are also in the
[guide](GUIDE.md#connecting-hosts).

**What happens if the code expires without being used?**
It lasts 10 minutes. While its window is open there is a countdown, and when it ends another code appears by itself, for up to
an hour; the previous one stops working. If you close the window, the host stays in the list with "The code expired", so you
can create another one or remove it. Once the host is connected, the code is no longer needed: it does not get disconnected when it expires.

**How do they communicate?**
The agent always makes the call; Sugaar never enters the host. The agent sends names and versions, and Sugaar only answers
whether it received them, or why not, and when to send the next ones: that is all it can be told. Only connections from
private networks are accepted.

**Is it encrypted?**
Yes, with TLS 1.3. Also, each end checks who the other one is: the agent only talks to the Sugaar that created the code, and
Sugaar only accepts connected hosts.

**Why does it say that a host is looking for another Sugaar?**
Its agent was installed with the code of a different Sugaar, or of this one before it was installed again, so it refuses to
report. That is the protection against someone taking the place of your Sugaar at the same address. It sent no data. Reinstall
the agent with a new code. Only the address is shown, because which host it is was not proven. The notice goes away when the
host connects, or three hours after its last attempt.

**Are the keys renewed?**
Yes, automatically. The ones that encrypt the data are new in every connection. The identity of each host and that of Sugaar
change every 90 days, and this is recorded in Log. Neither end throws away the old one until it sees the other using the new
one, so a cut in the middle disconnects nobody. To change the identity of a host right away: "New code", and install again.

**What if a host was off for a long time?**
Sugaar keeps its previous identity until every host has moved to the new one, or until the next renewal. A host that is
missing for that whole period may need a new code.

**What if I restore an old copy of the database?**
Hosts that renewed their identity after that copy will not be recognized: you have to give them a new code.

**The code is public. Can someone build a fake agent?**
They can build it, but not connect it: the protection is in the keys, not in keeping the code secret. They would need an
unused enrollment code or the private key of a connected host, and only an administrator of that host can read it.

**What if someone takes control of a connected host?**
They can lie about that host, for example by saying it is up to date. If they lie carefully, it does not show. They cannot
touch the data of other hosts, read Sugaar's data or give orders to anyone. If in doubt, disconnect the host.

**What does "Pause" do?**
It closes the port all the hosts report through. The agents stay installed and the data stays as it was; when you open it
again they come back by themselves, without another code. To take out a single host, use "Disconnect".

**Why does it say "Ubuntu Pro"?**
Ubuntu fixes its main packages for free. For many others, the patch only comes with that subscription, and `apt upgrade`
does not fix them. The options are to turn it on, remove the package if you do not use it, or accept the risk.

**Why is some data gray and cannot be changed?**
Because Sugaar reads it from the host, and the next reading would overwrite what you type. You can still change the exposure,
the note and, if it recognized a program wrongly, which one it is. When you disconnect the host, everything can be edited
again.

**What is "To review"?**
Unusual things in what a host reports: it uses an identity that was already replaced, it reports from another address, its
system changed, many programs disappeared or it has older versions than before. There is almost always an explanation, and
each warning says what it usually is. No warnings does not guarantee that the host is telling the truth.

**How often does it report?**
When it starts and every six or seven hours, with some randomness so they do not all report at once. You can change it for all
of them in Sugaar settings, and for a single one on its page: from every 15 minutes to once a day. If it cannot reach Sugaar,
it tries again after a minute and then waits longer each time, up to one try per hour.

**Does an important host need to report more often?**
Only if it changes a lot. Reporting more often shows sooner what changed on the host: a patch, a new program. New
vulnerabilities do not depend on it, because they are compared with the last report as soon as the lists are updated. For a
host that matters more, set its importance to high.

**How do I ask for a report right now?**
With "Ask for a report", in Hosts. Sugaar never enters the host: its agent asks every five minutes whether someone wants one,
so it takes up to that long. If the button is missing, the agent is from an earlier version and has to be updated.

**How do I know that something was fixed?**
It appears under "What was fixed" on the page of the host, with both versions and the date, and in Changes for all of them.
Sugaar compares the host right before and right after each report, with the same lists. So a decision, a change in the public
lists or disconnecting the host do not count as fixed.

**Why does it say "To be confirmed" or "It is back"?**
"To be confirmed": the host moved to another version of its system, and its patch list has not been downloaded yet. "It is
back": it was fixed, but it affects the host again, for example because an old version was restored.

**What does "Restart" mean under Pending?**
That the host already installed an update, but keeps using the previous version until it is restarted. Sugaar only tells you:
it does not restart anything.

## Products

**Where does the list of products come from?**
From the published vulnerabilities themselves: you can choose any product that appears in one. It updates by itself.

**How often is it updated?**
Vulnerabilities, and those already exploited, every 2 hours while Sugaar is open. The probability of exploitation and the
patches, once a day. End of support, once a week. When you open Sugaar, it first gets up to date.

**Can I choose when it updates?**
Yes, in Sugaar settings (in the menu with your name): automatic, every so many hours, on some days of the week, every so many days,
or only when you ask. The check of this computer is chosen separately. If you choose "only when you ask", new
vulnerabilities do not appear until you do it.

**What if Sugaar is closed at the time I chose?**
It does it once when you open it, even if it missed several. If there is no internet, it keeps trying every 15 minutes.

**My product is not there. What do I do?**
Type it anyway and choose "Add by hand". It stays "Not assessed". If it later appears in the lists with the same name, Sugaar
offers to link it. You can also add a source of your own that covers it.

**Why does it say "Not assessed" and not 0?**
Because it is not the same. Zero means Sugaar looked and found nothing. "Not assessed" means that the version is missing or
that no list knows the product.

**Do zero vulnerabilities mean it is safe?**
No. It means there are no published vulnerabilities for that version in the sources being used.

**What does "Verified" mean?**
That we checked how that product appears in each source. For the others, the result depends on how NVD recorded them.

**What if I don't know whether a host can be reached from the internet?**
Choose "I am not sure" and it is treated as if it could: it is better to check too much.

**Why are some programs on my Mac not listed?**
Because nobody published vulnerabilities under that name, or because it is not certain that it is the same program: both the
name and the vendor have to match. We would rather say we do not know it than show another program's vulnerabilities. If you
need it, you can add it by hand.

**A program was linked to another product. Can I fix it?**
Yes, in Inventory → Edit. The next readings respect the correction.

**Does it show Windows-only vulnerabilities on a Mac?**
No, if the list says so. When it does not say which system a vulnerability applies to, it is shown anyway.

**Which versions does it accept?**
Any that has a number: `2.4.62`, `X14.3`, `15.2(7)E3`, `RELEASE.2024-10-13`. If you do not know it, `?`: it stays not
assessed. When the public list gives the limit as a date or a code that cannot be compared with your version, the
vulnerability is shown as "probable" instead of being hidden.

**What if my spreadsheet has an everyday name, such as "apache" or "postgres"?**
The most common ones are recognized. The others are looked up in the lists by exact name and, if they do not match, the
preview says they will not be assessed. You can link them later from Inventory: check the vendor before accepting.

**Why does it say the version does not look like any published one?**
It has letters that no vulnerability of that product uses, so it is most likely mistyped. It stays not assessed: showing 0
vulnerabilities would give a false sense of safety.

**What is the environment for?**
To separate home, production, staging, testing or whatever you use. You choose it when you add the host, or later in its
details, and its products and vulnerabilities inherit it; a product can have a different one. In Vulnerabilities you can
filter by environment. It does not change the priorities: the importance of the host does that.

**Why does it say "No support" and "Move to" another version?**
Each program publishes patches for some branches for a while. When a branch ends, its last version keeps the vulnerabilities
that appear later. Sugaar suggests the closest branch with support, which is usually the smallest change. Before changing
branches, read the vendor's notes and have a backup.

## Settings

**What is an add-on?**
Something optional, such as alerts by Telegram or e-mail, or a language. They come with the program, turned off: one click in
Sugaar settings > Add-ons adds or removes each one, without restarting. Nothing is downloaded to add one. Removing it deletes
everything it kept. Anyone can write another: [ADDONS.md](ADDONS.md).

**Can I choose light or dark, or take the landscape away?**
Yes, in User settings > Appearance. By default it follows the system. If the system asks for more contrast, the landscape is
not shown.

**Why do I not see "Update the public lists" or "Check this computer"?**
Because there is nothing for them to act on: all the public lists are turned off, or this computer is not among your hosts.
They come back when you turn a list on in Sources or add this computer in Hosts.

**Who sees the changes I make in the settings?**
Language, password and how much to show are only yours. The rest applies to the whole installation and is recorded in the
log.

**If I choose to see 5, do I lose the others?**
No. There is a button to see more, or pages. The figures and exports always count everything.

**What happens to the hosts if I rename or remove an environment?**
Renaming changes it on all its hosts and products. If the one you remove is in use, you choose what to put instead.

**Can I change how the priority is calculated?**
No. The limits come from a public method that was measured; changing them would make that measurement worthless.

**How many hosts can it handle?**
It was tested with 5,000 products on 200 hosts and more than 600,000 vulnerabilities: the lists open at once and saving a
change takes between two and three seconds. At that size it uses about 1 GB of memory; in a home, much less.

**Why can't I choose more than 2,000 vulnerabilities at once?**
So that nobody decides on thousands by mistake. Narrow the filter and do it in parts.

## Priorities

**How is it decided which vulnerability matters most?**
With fixed rules. They start from the table that CISA, the US cybersecurity agency, published in June 2026, and add EPSS.
There are four questions about the vulnerability and one about the host:

1. Is it already being exploited?
2. Can the attack be automated?
3. Does it give total control of the host or the program?
4. How likely is it to be exploited in the next 30 days (EPSS)?
5. Can the host be reached from the internet?

| Priority | In general | Suggested deadline |
|---|---|---|
| P1 | Already exploited and the risk is high, or everything is in place for it to happen | 3 days |
| P2 | The rest of what is already exploited, or an easy and serious attack from the internet | 14 days |
| P3 | Likely to be exploited | 30 days |
| P4 | Can be automated or gives total control, but is unlikely | 60 days |
| P5 | The rest | Next update |

The importance you give the host moves it up or down one step. What is already exploited never goes down. The exact table, how
it was measured and where it departs from CISA are in [PRIORITIES.md](PRIORITIES.md).

**How do I know that there is a new version?**
Sugaar tells you at the top of the summary. By default, only about big changes and security fixes; in Sugaar settings > New versions
of Sugaar you can choose all of them, or none. To find out, once a day it asks GitHub for the
list of published versions. The request says nothing about you or your version, although GitHub sees your internet address, like
any site. With «Never tell me», or if the public lists are only updated when you ask, it does not ask.

**How do I update Sugaar?**
If you installed it with one of the published installers, press **Update** in the notice and then **Restart now**. It downloads the
installer from GitHub, checks that it is the published one and puts it in place of yours. Your data is not touched, but the
earlier version may not be able to open it afterwards. If you built it from the source, or it cannot be replaced, the notice
takes you to GitHub. Nothing is ever installed without asking you. The agents of the other hosts are updated on each one.

**Does it use artificial intelligence?**
No. It decides with fixed rules: the same data always gives the same result, and each priority says its reason. It does not ask
any chatbot or send your data to an AI. One of the public figures it reads, EPSS, does come from a machine learning model, made
by FIRST. The program was written with the help of an AI, but does not carry one inside.

**Is it the best method there is?**
Nobody can claim that. We compared it with others on 142 vulnerabilities that began to be exploited between July 2025 and
December 2026. By reviewing 12% of the vulnerabilities, it found 45% of those. Sorting by CVSS, with the same work, 31%.
Sorting only by EPSS, 46%: it does not predict better than EPSS, but it also takes into account whether the host is exposed
and how much damage the vulnerability can do. These are few cases, and no rule is always right. There is a
[technical report](paper/paper.pdf) with the details.

**Why doesn't a vulnerability with a public proof of attack go up in priority?**
Because when we measured it, it did not help to predict which ones would be exploited. It is still shown, as information.

**What does "Look for traces of an intrusion" mean?**
That the vulnerability is already exploited and gives total control. Fixing it closes the door, but does not remove anyone who
already got in.

**Why not sort only by severity (CVSS)?**
Because CVSS says how much damage a vulnerability can do, not whether anyone uses it. First comes what is already exploited,
then what is likely to be exploited, and only then severity.

**Why does a ten-year-old vulnerability appear in an up-to-date program?**
Because NVD wrote "all versions" and never said which one fixes it. Most likely it is already solved. In the programs Sugaar
reads on a Mac, if it is more than five years old and is not being exploited, it goes to P5.

## Decisions

**What do I do with a vulnerability that does not affect me?**
Record a decision, with the reason. There are three: "Not applicable" (it does not affect you), "Mitigated" (it affects you,
but you already protected yourself in another way) and "Risk accepted" (it affects you and you live with it). The vulnerability
leaves the pending list.

**Does it come back?**
Yes, if something changes that was not known when you decided: the decision expires, the vulnerability begins to be exploited
or the host becomes exposed to the internet. It appears as "Reopened", with the cause and the previous reason, so you can
confirm it or change it.

**Why do "Mitigated" and "Risk accepted" ask for an expiry date?**
Because a protection may stop being there, and a risk accepted today may not be acceptable tomorrow. Six months are suggested,
and you can change it. For "Not applicable" it is optional.

**Which dates does it accept?**
| Field | From | To |
|---|---|---|
| Version checked | 10 years ago | Today |
| Date of the decision | 10 years ago, and not before the vulnerability | Today |
| Expiry, if mitigated or accepted | Tomorrow | One year from now |
| Expiry, if not applicable | Tomorrow | Five years from now |

What was entered earlier with another date stays as it is as long as you do not change it.

**Does it apply to all my hosts?**
No: it applies to that vulnerability on that host. If you want it to apply everywhere, choose "All hosts".

**What if another vulnerability of the same program is published?**
It appears anyway: each decision is for a single vulnerability.

**I already updated the program. Do I have to mark anything?**
No. When Sugaar reads the host again and sees the new version, the vulnerability disappears by itself. If the host was added by
hand, you have to change the version in Inventory.

## Sources

**How do I know the sources are good?**
Almost all of them are the original source: CISA and NIST (US government), Ubuntu, Debian and Microsoft. EPSS, from FIRST and
Empirical Security, is an estimate and not a fact. endoflife.date is maintained by volunteers: it is used for end of support and
to show names better. Official does not mean free of errors.

**How do I know they were not tampered with on the way?**
There is no total certainty. Sugaar makes it harder and helps it to be noticed:

- It only downloads over an encrypted connection (`https`) and does not follow to any site other than the chosen one.
- It rejects incomplete lists and compares the NVD files with their checksum. The checksum is on the same site: it detects a
  damaged file, not someone who broke into NVD.
- If a list changes suddenly, it keeps the previous one and asks for someone to review it.
- It warns you if the sources contradict each other or if one stopped bringing news.
- It records each new file with its address and its SHA-256 fingerprint, so you can compare it with another copy.

It does not detect small, gradual changes on the original site. Nor an antivirus or proxy that inspects the traffic and has a
certificate installed on the computer.

**Why does it say a source is "Halted"?**
Because the new list was too different from the previous one; for example, many vulnerabilities disappeared. It may be an error,
tampering or a real change. The previous data stays in use until someone accepts the new one in Sources or the site fixes it.

**Can I choose which sources to use?**
Yes, in Sources → Configure. When you turn one off, its data is deleted and a notice stays visible on every screen, because the
result is less complete.

**What if I open it for the first time without internet?**
It opens anyway: you can create the user, check the computer and add hosts. But there is nothing to compare with, so it shows no
results and says so. It tries again every 15 minutes while it is open; when it manages to download the lists, it recognizes the
missing programs by itself.

**What if it already has the lists but there is no internet?**
It works with the last thing it downloaded, and tells you. What was published later does not appear until the connection is back.

**What if the download is cut halfway?**
It continues where it was, whether the internet fails or the program is closed. The large list comes split by year: years already
saved are not downloaded again, and the one that was halfway is discarded and downloaded again. Until the first download
finishes, it warns you that the data is incomplete.

**Does it work on a network without internet?**
Each source can be downloaded from an internal copy, over `https`, with the same file names. You have to trust that copy: whoever
controls it decides what is seen.

**Can I add my own sources?**
Yes, from a file or an address, as a CSV spreadsheet, a JSON list or CSAF 2.0, which many vendors use. For now, only notices with a
CVE number are accepted, and each address is a single file.

**Can a source of mine hide a vulnerability?**
No. It can only add vulnerabilities or raise their priority. Each result says which source it came from.

**Is there a source for macOS?**
Its vulnerabilities come from NVD, and end of support from endoflife.date. Apple publishes its notices as pages to read, not as a
list for programs.

**Which formats does a custom source accept?**
CSV spreadsheet, JSON list with the same fields, and CSAF 2.0. The columns are `cve`, `product`, `versions`, `exploited`, `cvss`
and `note`. If something is badly written, nothing in the file is used, Sugaar says on which line, and if you were replacing a
previous one, that one stays.

**Does Sugaar warn me if a custom source looks odd?**
Yes. Before saving it, Sugaar measures what it would change on your hosts, and asks if it adds 50 vulnerabilities or more, moves 10
or more up to P1 or P2, reopens 5 or more decisions, if more than half of its notices disappear or change versions, if it mostly
names vulnerabilities NVD does not know, or if it brings years that have not arrived yet. You decide whether to use it anyway, and
that is recorded in the log. The sources that are checked by themselves once a day are halted by a sudden change, and keep the
previous data until you accept it. What is badly written or goes over the limits cannot be accepted.

**What if the internet is cut, or the file disappears, while I load it?**
Nothing is saved, or the previous version stays. If the site does not say how large the file is, it is not used: a cut would look
the same as a complete download.

**Do I have to update the data by hand?**
No. While Sugaar is open, it updates it by itself. At the top right you can see how recent it is; click the date to go to Sources,
where you can ask for a check right away.

## Security

**What happens if someone writes code in a field?**
Nothing: it is saved and shown as text. This applies to every field, to the files you import and to what the hosts report. Also,
the page can only run Sugaar's own code, and data always reaches the database separate from the commands.

**Do the fields have a maximum length?**
All of them. The page tells you when you reach the maximum, and the program checks it again on its own, because the page can be
bypassed.

| Field | Maximum letters |
|---|---|
| Reason of a decision, note of a host | 500 |
| Note of a product | 250 |
| Version, host, owner | 100 |
| Environment, name of a source | 60 |

**Why did a text I pasted change?**
Repeated spaces are joined, and characters that cannot be seen are removed. Some of them turn the text around or make two different
names look the same.

**Can I keep passwords in the notes or the reasons?**
Better not. They are encrypted on the disk, but anyone who signs in to Sugaar can read them, and they stay in the backups. The
reason may also stay in the log.

**If I export a spreadsheet, can it carry a dangerous formula?**
No: anything that starts like a formula comes out marked as text.

**What if I load a malicious file as a source?**
The file is only read: nothing in it is run, neither in the program nor in the page, and there are limits on size, notices and
ranges. What it can do is lie: make up vulnerabilities or say one is already exploited, and so waste your time or reopen decisions.
It cannot hide or lower what the others say. Each vulnerability shows which source reports it. When you remove the source,
everything it added goes away, and the decisions it had reopened are valid again.

**How much space does it take? Does it grow forever?**
The public lists take about 400 MB and are replaced, so they grow slowly, as vulnerabilities are published. Your own data usually
takes less than 1 MB. The daily detail of vulnerabilities is kept for a month, and after that only the summary stays. The log of
actions is never deleted: it is what lets you know who did what.

**Where is the log kept? How do I hand it over in an audit?**
It is complete and encrypted in Sugaar's database (`sugaar.db`); the page shows the last 300 actions. With "Export for an audit"
you download all of it, or between two dates, as a spreadsheet or JSON. That file is no longer encrypted. The export is recorded
too.

**Can the log be altered?**
Not from Sugaar: there is no way to edit it or delete it. Someone with the key of the database could do it from outside. Each action
has a consecutive number and, when you export, Sugaar warns you if one is missing; a changed text, however, does not show.

**What if an official list brings an impossible number or date?**
An EPSS outside 0 to 100% means that list is not used and the previous one stays. A CVSS outside 0 to 10 is ignored. A date that does
not exist in KEV does not delete the vulnerability: it stays as exploited, with an unknown date.

## Languages

**Which languages does Sugaar have?**
English, which is the default. Spanish and Basque also come with the program, and are added with one click in Sugaar settings >
Add-ons. Each user picks theirs in User settings, in the menu with their name, or "Same as the browser".

**Can I add another language?**
Yes, in Sugaar settings > Add-ons > Another language. Download the template, which is a JSON file with every English text, write the translations and upload it.
Anything missing is shown in English. The format is in [TRANSLATING.md](TRANSLATING.md).

**Why was my language file rejected?**
Because some text has broken `{holes}`, where the data goes, or formatting that is not in the original. Sugaar says which one and
why.

**Can a language file carry dangerous code?**
No: it only has texts, and nothing in it is run.

**What about the terminal?**
Commands use the language of the system, or the one you ask for with `--lang`. Only the built-in languages are there: English,
Spanish and Basque.

## Privacy

**Does anyone find out which products I use?**
Not through the public lists: they are downloaded whole and compared on the computer. The sites see the internet address you
download from, and can work out which Ubuntu versions there are, and whether there is Debian or Windows.
A custom source with an address receives one request per day.
