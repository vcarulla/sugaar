# Changes

The format follows [Keep a Changelog](https://keepachangelog.com), and the versions, [Semantic Versioning](https://semver.org).
While it is 0.x, anything can change.

## [0.1.4]

- The agent for the other hosts is a small program of its own, and the page of the code says how to download and install it on each system.
- The version and the build are shown when signing in, at the bottom of each page and in the new About Sugaar.
- Sugaar tells you when there is a new version: only the important ones, all of them, or none.
- Sugaar can update itself from that notice, if it was installed with a published installer, and restart.
- Add-ons: alerts by Telegram or e-mail, and the languages, are added or removed with one click in the settings.
- In Basque too.
- Language files say the version of Sugaar they were made for, and a downloaded one brings every text, also the missing ones.
- The installer for macOS explains how to allow Sugaar the first time, with a button that opens that setting.
- On a Mac there are no longer two copies of Sugaar after installing it in both ways.
- What was fixed on each host, with the versions and the date, also for all of them together and as a CSV.
- Changes says why each vulnerability is no longer there.
- You can choose how often the hosts are checked, for all of them or for each one, also this computer, and ask one for a report. The agents have to be
  updated for this; the earlier ones keep reporting as before.

## [0.1.2]

First public version. The earlier ones were only drafts.

- Inventory of the computer where it runs, of others with an agent (Linux, Windows and macOS), by hand and by CSV.
- Vulnerabilities from NVD, KEV and EPSS; patches of Ubuntu, Debian and Windows; end of support.
- Priorities P1 to P5, each with its deadline and its reason.
- Decisions with an expiry date, changes over time and a log that can be exported.
- Sources of your own, in CSV or CSAF 2.0.
- In English and Spanish, and any other language can be added.
- Encrypted data, and installers for the three systems.
