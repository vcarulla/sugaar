# What was checked, and how

Updated every time something is tested. "Automatic" means there is a test that runs again with every change.

## Texts

| What | Result | How |
|---|---|---|
| Each text of the 15 routes that receive text, with 13 hostile contents (SQL, code, invisible characters, formulas) | None breaks the program or changes the database | Automatic |
| Each one with 20,000 letters | Rejected | Automatic |
| A new route nobody reviewed | The test fails until it is added | Automatic |
| Limits of the page against those of the program | They match, or the page is stricter | Automatic |
| Code in product, version, host, environment, owner, notes, reason and sources | It does not run in the 8 screens, 2 cards and 3 forms | By hand, in Chrome |
| A reason of 500 letters without spaces | Does not stretch the page or the table | By hand, in Chrome |
| A note from before the limits | Does not stop the reports of the host and is not lost | Automatic |

Found and fixed: the reason had no limit in the page; when adding this computer, the environment could be huge; a reason
given in bulk reached the log without being cleaned, even if it changed nothing; invisible characters were accepted.

## Custom sources

| What | Result | How |
|---|---|---|
| Malformed CSV and JSON, when adding and when replacing | Nothing is used and the previous one stays | Automatic |
| The same file | Does not record a change | Automatic |
| Small files that multiply when read | Rejected | Automatic |
| A source that lies | It can alarm, not hide. When it is removed everything goes back, including decisions | Automatic |
| One that changes things a lot | Sugaar asks first. The permission is only valid for that content | Automatic |
| Notices emptied or padded to disguise a loss | Detected | Automatic |
| Connection cut halfway, in three ways | The partial file is not saved | Automatic |
| File moved or program closed while loading | Clear message, nothing is saved | By hand, simulated in Chrome |

Found and fixed: a 172 KB CSAF generated 20 million rules; a cut without a reported size looked like a complete download;
the notes of one source could cover those of another.

## Replacing the program

| What | Result | How |
|---|---|---|
| Sugaar replaced by another version with a tab open | It used to show an internal error when signing in. Now the tab reloads by itself, on the same screen | In Chrome, with two versions |

## Dates and numbers

| What | Result | How |
|---|---|---|
| Dates that do not exist, 29 February, year 0 or 9999, another format | Rejected | Automatic |
| Future, very old or expired, one by one, in bulk and by CSV | Rejected with the reason | Automatic |
| Old decisions outside the limits | They can be edited without touching the date | Automatic |
| Limits in the forms | The same as those of the program | By hand in Chrome |
| Negatives, decimals, NaN, infinity, imaginary numbers, hexadecimal, exponents | Rejected in CVSS, EPSS, port and identifiers | Automatic |
| The real KEV, EPSS and life cycles of 30 December 2026 | They pass whole, without losing any date | By hand |

Found and fixed: it was possible to enter a checked version in the future and an expiry date in the year 9999, which in
practice hid the vulnerability forever; EPSS accepted negatives and NaN; a custom CVSS accepted `1e1` and `0x1p3`.

## Trend and log

| What | Result | How |
|---|---|---|
| Chart with 0, 1, 2 and 328 days, and with everything at zero | Drawn correctly, or explains why not | By hand in Chrome, simulated history |
| Exporting more than 300 actions, by dates | All those of the period come out | Automatic |
| Actions deleted from outside, at the beginning, in the middle or at the end | Says how many numbers are missing | Automatic |

## Hosts that connect

| What | Result | How |
|---|---|---|
| An agent of another Sugaar pointed at the same address and port | It refuses to report and sends nothing | On a real host |
| The same, seen from Sugaar | The page says so, with the address and what to do | Automatic and in Chrome |
| 500 different addresses knocking; the same one insisting | Only the last 20 are kept, for three hours; insisting does not refresh the page | Automatic |
| Invented names, HTML or quotes instead of an identity | Ignored | Automatic |
| A code that expires with its window open | Another one appears and the previous one stops working; after six it waits for a click | In Chrome, with 12-second codes |
| Renewing a code for another host, on another port, or once the host connected | Rejected; no loose code is left | Automatic |
| The page renewing codes on its own | It does not keep the session open | Automatic |

## Settings

| What | Result | How |
|---|---|---|
| Hours, days, times and amounts out of range, with decimals, as text, huge or with SQL inside | Rejected; if one part is wrong, nothing is saved | Automatic |
| A whole year with its clock changes, at 2:30 every day | 365 times, one per day | Automatic, simulated clock |
| Sugaar closed for weeks; computer clock set back | It is done once when opening | Automatic, simulated clock |
| "Only when you ask" for 50 hours | It did nothing on its own | Automatic, simulated clock |
| A time chosen one minute ahead | It updated at that time | In Chrome, real clock |
| Lists with errors; no internet | Four tries; without internet, it keeps trying | Automatic |
| Environments: empty, repeated, too long, with HTML inside, in use, more than 50 | Rejected or shown as plain text; none is left behind when renaming or removing | Automatic and in Chrome |
| All the public lists turned off, or this computer not added | Their settings are not offered; everything else still opens | In Chrome |
| An add-on that was not added | Its script is not loaded, it does not run and its requests are rejected | In Chrome and automatic |
| Removing an add-on, also while it is working | Nothing of what it kept is left | Automatic |
| An add-on that breaks | It is noted in the output and Sugaar goes on | Automatic |
| Program built without add-ons | It works and contains nothing of them | Automatic |
| A host allowed to report once a day, with the alerts on | It is not called silent after 24 hours, but after four days | Automatic. It was called silent: fixed |
| Updating to an older version, one that is not the announced one, or from a program built from the source | Rejected | Automatic |
| An installer that is not the published one, of another version, or that fails | The program stays as it was, and the page says why | Automatic |
| Updating on a real Mac from the page, and restarting | Installed in 5 seconds and open again in 1, with the same data; a second Sugaar was not left | By hand with an invented version, 2027-01-02. On Windows and Linux: not tested yet on a real computer |
| Light, dark and same as the system, with and without the landscape | It is kept after reloading; each user has theirs | In Chrome and automatic |
| Faintest text over the most difficult part of the landscape | 4.69:1 in dark and 4.66:1 in light; 4.5:1 is the minimum recommended | Measured |
| A theme that does not exist, with HTML inside, or an address as the picture | Rejected | Automatic |
| Two users with different amounts to show | Each keeps theirs | Automatic |
| Sign-out time shortened with a session open | It closes at the new time | Automatic |
| 6,387 vulnerabilities on a single page | 0.3 s | Measured in Chrome |

## Languages

| What | Result | How |
|---|---|---|
| A browser in a language that Sugaar does not have | Everything in English until that language is added; then it changes at once | In Chrome |
| Adding a language that does not exist, twice, or with SQL or a path in its code | Rejected | Automatic |
| Every text of the program and of its built-in languages | The list is taken from the code; a missing or leftover text stops the build | Automatic |
| Each section and window in another language | No text left in English | By hand in Chrome |
| Language file with scripts, images, unclosed tags or extra formatting | Rejected, and the previous one stays | Automatic and in Chrome |
| Missing, invented or repeated data between braces; missing plurals; invisible characters; 2 MB or more | Rejected, naming the text | Automatic |
| Half-translated file | What is missing is shown in English | In Chrome |
| Two users with different languages; removing a language in use | Each keeps theirs; the removed one goes back to that of the browser | Automatic |
| An agent sending messages that multiply when shown, or terminal codes | The report is rejected | Automatic |

## A connected host that wants to do harm

A review by someone who had not seen the code, on 2026-12-31, found these. All were reproduced first and then fixed.

| What | Result | How |
|---|---|---|
| Thousands of made-up installations of the same product | They used to take more than 1 GB. Now 50 of each product and 2,000 in all are kept, and Sugaar says how many it left out | Automatic |
| Inventing more in every report | The limit is for the host, not for the report. Up to ten reports in a row, and then one a minute | Automatic |
| A host with an absurd number of vulnerabilities | 20,000 are kept, plus as many urgent ones, and the summary says so | Automatic |
| Millions of empty items in one report | Rejected before reading them | Automatic |
| A report whose list of notices is null | It used to leave the page of everyone without data. Now it is an empty list | Automatic, in Chrome |
| Renewing its identity all the time | Once a day at most | Automatic |
| Disconnecting it | Its inventory can be deleted at the same time | Automatic |
| A container or an app with an absurd version or name | Only that text is left empty. It used to stop the whole report | Automatic |
| Another program of this computer failing the password on purpose | The owner waits 30 seconds at most. It used to be 5 minutes | Automatic |

## Volume

| What | Result | How |
|---|---|---|
| 5,000 products on 200 hosts, 642,920 vulnerabilities | It used to freeze the page. Now a page of the list takes 0.07 s, sorting or searching up to 0.7 s, and saving a change 2.5 s. It uses about 1 GB of memory | Measured in Chrome |
| Same result before and after making the assessment faster | Identical, all 642,920 | Compared by fingerprint |
| Filters, columns and totals | Same as counting them one by one | Automatic, invented data |
| Exporting 38,792 rows (26 MB) | 3.4 s, none missing; it stops if the vulnerabilities change halfway | In Chrome and automatic |
| Filters written by hand in the address: invented columns, impossible pages, SQL, very long texts | They find nothing or are rejected | Automatic |
| Choosing more than 2,000 rows to decide on | Rejected, saying what to do | Automatic |
| The page refreshing on its own | It does not keep the session open | Automatic |
| 100 days of history | One month of detail and the whole summary are kept | Automatic |
| Reordering the whole code: 101 requests to the program from before and from after, on copies of the same database | Same answers, leaving out times, sizes and record numbers | By hand, 2026-12-31 |
| Faster queries, with the complete public lists and 9 hosts: 30 searches and the 1,637 vulnerabilities found | Same results as before. Opening the page: from 640 to 250 ms; after a change: from 630 to 95 ms; searching a product: from 140 to 36 ms | By hand, 2026-12-31 |
| Totals of the public lists, which are remembered | They change after a download or when a list is turned off | Automatic |
| Using the page in a real Chrome: signing up, adding and deleting a product, deciding, changing the options, a port that is taken | It does what it should, without errors in the page or requests to the outside | Automatic (skipped where there is no Chrome) |
| Every section and the windows opened from them, at the size of a computer and of a phone (390 points) | Nothing is wider than the screen. The languages window was: fixed | Automatic |
| Installing on a Mac, opening from the icon, opening again, first user, opening with the computer (the file, not a real sign-in), closing from the page, uninstalling | Each does what it should. The data stays after uninstalling | By hand, on macOS 27, 2026-12-31 |
| The same on Windows 11, plus installing over an open one and uninstalling with the command that Windows keeps | Each does what it should. The first time the database did not open, because of how Windows writes folders: fixed. Done through a remote connection: the icon, the browser, the key store of Windows and a real sign-in are not tested | By hand, 2026-12-31 |
| Programs installed on a real Windows 11, against the full lists | The 34 programs of that computer are read in a tenth of a second, and an exploited WinRAR vulnerability shows up. Of 25 other common programs, tried only by name, 20 were recognized, and 2 more were then added by hand. 214 false ones from the old Edge appeared: fixed | By hand, 2026-12-31 |
| Automatic tests on Windows 11 | They pass, without those in the browser and one that needs Go | By hand, 2026-12-31 |
| Closing with connections that the browser opened and never used | It ends at once. It used to take five seconds | Automatic |
| Icon next to the clock on a Mac: open, close | It appears when Sugaar opens and goes away when it closes, with the data saved. Clicking it and its menu: not tested yet; nor the icon on Linux | By hand, with captures of the menu bar, 2026-12-31 |
| Installing over an earlier version on a real Windows 11 and opening it | The icon appears next to the clock, and the installed programs show up without asking for them | By hand, 2026-12-31 |
| Agent installed on a real Windows 11, reporting to a Sugaar on a Mac | It connects and sends 31 products. The service runs without administrator rights, only the system, the administrators and its account can open its folder, and nothing is left over from installing. Without --user-programs, the ones installed for a single user are not seen | By hand, 2026-12-31 |
| The same with `--user-programs` | It sends 35 products: the four of that person are added, and Visual Studio Code shows its vulnerabilities. The service can read that list and was given nothing else of theirs | By hand, 2026-12-31 |
| Someone who fills their list with made-up, repeated, very long or invalid entries | What is for everyone and what is of others stays the same, and the report is accepted | Automatic. With several real accounts on one computer: not tested yet |
| Installers for macOS, Linux and Windows | All are built. The one for Linux has never been run | By hand, 2026-12-31 |
| Another program in the port of Sugaar: one that invents the answer, one that redirects and one that asks the real Sugaar | None is taken for Sugaar, so its page is not opened | Automatic (`TestAlive`) |
| Opening from the icon when something is wrong | The reason is saved in a file and shown | By hand, 2026-12-31 |
| A host asking its Docker for the containers | No connection is left open | Automatic |
| Closing and opening Sugaar while a host is silent | It is told once, not again | Automatic |
| The agent as a program of its own, built for the three systems | It carries neither the page nor the database. On a Mac it starts, is signed as the system asks and shows what it would report | Automatic, and by hand on macOS 27, 2027-01-02 |
| Choosing the system and its option in the window of the code | Only its commands appear, and what it links to has the name that is published | Automatic, in Chrome |

## Not checked

- A computer whose clock is wrong: dates are compared with it. Sugaar only warns if a list seems to come from the future.
- A complete daily check that is halted because a source adds a lot: the calculation was tested, not the whole path.
- The interface on Windows and Linux, in other browsers and on a real phone.
- The agent as a service on a Mac, and Windows Server.
- Installing the new, separate agent as a service, also over the earlier one, on a real Linux or Windows.
- Names that look the same but use letters from another alphabet: they are accepted as different.
- A security review by someone from outside.
