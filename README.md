<p align="center"><img src="assets/social.png" alt="SUGAAR" width="820"></p>

<h3 align="center">Know what to patch first.</h3>

<p align="center"><i>Ekaitzaren aurretik</i> (Basque): before the storm.</p>

<p align="center">
<a href="https://github.com/vcarulla/sugaar/actions/workflows/ci.yml"><img src="https://github.com/vcarulla/sugaar/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://github.com/vcarulla/sugaar/releases"><img src="https://img.shields.io/github/v/release/vcarulla/sugaar?label=release&color=0A5A4F" alt="Latest release"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-0A5A4F" alt="License: AGPL-3.0"></a>
<img src="https://img.shields.io/badge/runs%20on-Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-0A5A4F" alt="Runs on Windows, Linux and macOS">
</p>

<p align="center"><b>English</b> · <a href="README.es.md">Español</a></p>

<p align="center">
<a href="#install">Install</a> ·
<a href="#how-it-decides">How it decides</a> ·
<a href="#security-and-privacy">Security and privacy</a> ·
<a href="#limits">Limits</a> ·
<a href="docs/GUIDE.md">Guide</a> ·
<a href="docs/FAQ.md">FAQ</a>
</p>

Your computers have thousands of known vulnerabilities, and nobody can fix them all today. SUGAAR reads what you have
installed, compares it with the public lists, and gives each vulnerability a **deadline you can explain**: 3 days, 14, 30,
60, or the next update.

It is one program, with nothing else to install. There is no cloud and no account to create, and your inventory stays
encrypted on your computer. It does not use artificial intelligence either: it decides with [fixed rules](#how-it-decides), which
always give the same result for the same data. How they were chosen and how well they work is in the
[technical report](docs/paper/paper.pdf).

<p align="center"><img src="docs/img/demo.webp" alt="From the summary to the vulnerabilities already being exploited, one of them in detail, and what to do on a host" width="820"></p>

<p align="center"><sub>Invented hosts, real public data from 31 December 2026: of 5,914 known vulnerabilities, 60 need attention in the coming weeks.</sub></p>

## What it does

- **Finds what you have.** It checks the computer it runs on. A [small agent](docs/GUIDE.md#connecting-hosts) reports from others, and you can also use a
  CSV or a search box.
- **Tells you what goes first.** It combines confirmed exploitation, probability of exploitation, severity and whether the
  host can be reached from the internet.
- **Says what to do.** Which version to update to, which patches are missing, what needs a restart and what no longer has
  support.
- **Remembers your decisions.** "Does not apply" and "risk accepted" have a reason and an expiry date. If the situation
  changes, the decision comes back for review.
- **Keeps a record.** Who changed what, and how the pending work evolves over time.

<table>
<tr>
<td width="50%"><img src="docs/img/vulnerabilities.webp" alt="List of vulnerabilities, most urgent first"><br><sub>Every vulnerability, most urgent first</sub></td>
<td width="50%"><img src="docs/img/host.webp" alt="What to do on one host"><br><sub>What to do on one host</sub></td>
</tr>
</table>

## Install

**1. Download** the file for your system from [Releases](https://github.com/vcarulla/sugaar/releases).

| System | File | Then |
|---|---|---|
| Windows | `sugaar-setup-<version>-windows-amd64.exe` | Open it |
| macOS | `sugaar-<version>-macos.dmg` | Drag Sugaar to Applications, and [allow it once](docs/FAQ.md#installing-on-a-mac) |
| Linux | `sugaar-<version>-linux-amd64.tar.gz` | Unpack it and run `./sugaar install` |

**2. Open Sugaar.** It opens in your browser and asks you to create a user. That user only exists on your computer.

**3. Choose what to watch.** Start with this computer: it shows what it found before saving it.

The first time, it downloads the whole NVD database (about 265 MB) and needs a few minutes. After that, only the changes.

> [!NOTE]
> The installers are not signed yet, so Windows and macOS warn that they do not know the author. You can check that a file
> was built here, from this code: `gh attestation verify <file> --repo vcarulla/sugaar`. Each release also has a
> `SHA256SUMS`.

<details>
<summary>Build it yourself</summary>

With the [Go](https://go.dev) version stated in `go.mod`, or a later one:

```bash
git clone https://github.com/vcarulla/sugaar && cd sugaar
go run ./cmd/package -here     # builds it for this computer and installs it
go run ./cmd/package           # makes the installers for every system, in dist/
```

</details>

## How it decides

The first rule that is met applies.

| Priority | Reachable from the internet, or not confirmed | Internal | Deadline |
|---|---|---|---|
| **P1** | Already exploited, and it can be automated or gives total control. Or a full attack with EPSS ≥ 10% | Already exploited, with a full attack | 3 days |
| **P2** | The others already exploited. Or a full attack. Or EPSS ≥ 10% | The others already exploited | 14 days |
| **P3** | Can be automated or gives total control, with EPSS ≥ 1% | EPSS ≥ 10% | 30 days |
| **P4** | Can be automated or gives total control | Can be automated. Or gives total control, with EPSS ≥ 1% | 60 days |
| **P5** | The rest | The rest | Next update |

A *full attack* can be automated **and** gives total control. Then the importance you give to each host moves the result one
step.

**Does it work?** We went back to four past dates and looked at which vulnerabilities were exploited later (142 of them).
For the same amount of work, this is how many each method had put first:

| Work done | SUGAAR | Sorting by EPSS | Sorting by CVSS |
|---|---|---|---|
| 11.6% of the vulnerabilities | 45% | **46%** | 31% |
| 18.0% | **58%** | 51% | 43% |

It does better than CVSS. It does **not** predict better than EPSS alone: at first they tie, and the later advantage is
small and doubtful. What SUGAAR adds is exposure, damage and a deadline with its reason. The rules, where they depart from
those of CISA and why, are in [PRIORITIES.md](docs/PRIORITIES.md); the evaluation, in the
[technical report](docs/paper/paper.pdf).

## Where the data comes from

| Source | What it gives |
|---|---|
| [NVD](https://nvd.nist.gov) (NIST) | Vulnerabilities, affected versions and severity (CVSS) |
| [KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (CISA) | What is already being exploited |
| [EPSS](https://www.first.org/epss/) (FIRST) | Probability of exploitation in the next 30 days |
| Ubuntu, Debian and Microsoft | Which patch fixes each vulnerability |
| [endoflife.date](https://endoflife.date) | Until when each version has support |

You can turn off each one, use a copy of your own, or add sources in CSV or CSAF 2.0. The project is not affiliated with
any of them, and none of them endorses it.

## Security and privacy

- **Your inventory does not leave.** The lists are downloaded whole and compared on your computer. The requests do not say
  which products you have; they only reveal which Ubuntu versions there are, and whether there is Debian or Windows.
- **No telemetry.** Nobody is told that you use it. Once a day it asks GitHub if there is a new version, without saying
  which one you have, and you can turn it off.
- **Encrypted on disk**, with the key in the key store of your system.
- **Only for you.** The page is only served to your own computer. The agents only send, through a separate encrypted port:
  there is no command they would obey.

What it protects, and what it does **not**, is in [SECURITY.md](SECURITY.md). That is also where to find how to report a
vulnerability in private.

## Limits

- It is a **first version** (0.x), kept by one person. Nobody from outside has audited it yet.
- It looks at versions, not at configuration: some vulnerabilities will not apply to you. That is what decisions are for.
- "Nothing listed" does not mean "safe": nobody publishes everything.
- System patches are only compared on Ubuntu, Debian and Windows. On other Linux distributions it reads the containers.
- It has a single role: everyone who signs in can do everything.
- If you have to comply with CISA's BOD 26-04, use its deadlines: Sugaar's are sometimes longer.

## Made by talking to an AI

SUGAAR is *vibe coded*. [Victor Carulla](https://github.com/vcarulla) decided what it had to do, tried it and questioned it;
[Claude](https://claude.com/product/claude-code), by Anthropic, wrote the code, the tests and the documents.
The AI helped to make the program, but is not part of it: when you use it, there is none.

You have good reasons to be wary of that in a security tool, so do not take our word for it:

- [CHECKS.md](docs/CHECKS.md) lists what was tested, how, what failed, and what has **not** been checked.
- The tests run on Windows, Linux and macOS with every change, and include hostile input and a real browser.
- The method was measured, and the results that do not favour it are published too.

If you find something wrong, please [tell us](CONTRIBUTING.md).

## More

[Guide](docs/GUIDE.md) · [Questions and answers](docs/FAQ.md) · [Translate it](docs/TRANSLATING.md) ·
[Write an add-on](docs/ADDONS.md) · [Contribute](CONTRIBUTING.md) · [Changes](CHANGELOG.md)

**The name.** Sugaar is a figure of Basque mythology: a serpent tied to storms, seen crossing the sky as a sickle of fire.
It also stands for *System for Unified Gathering and Analysis of Asset Risks*.

## License

[AGPL-3.0](LICENSE). You can use, study, change and share it. If you change it and let others use it, also over a network,
you have to offer them your code. The libraries it includes keep [their own licenses](THIRD_PARTY.md).

The code is free; the name, the logo and the landscape are not part of that license. What you can do with them is in
[BRAND.md](BRAND.md).
