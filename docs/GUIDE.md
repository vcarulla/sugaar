# Guide

## Commands

```bash
sugaar                       # opens the page at http://127.0.0.1:8787
sugaar open                  # the same, without keeping the terminal busy
sugaar install               # leaves it among your applications; «uninstall» removes it
sugaar update                # downloads the lists that are out of date, without opening the page
sugaar catalog load <file>   # adds products of your own to this installation
sugaar key show              # recovery key: keep it away from this computer
sugaar key load              # to open a copy of the database on another computer
sugaar agent --help          # report the versions of another host
sugaar licenses              # the license of the program and those of its libraries
sugaar --help                # options
```

Sugaar is installed only for you and needs no administrator rights. While it is open, its icon is next to the clock (in the
menu bar on a Mac): a click opens the page, and the other button shows the menu. Close it there, or in the menu with your
name > **Close Sugaar**. In **Sugaar settings** you can have it open when the computer starts.

When there is a new version, Sugaar tells you and can install it: **Update**, and then **Restart now**. By hand, close it and
install the new one over it. The data is kept apart and is not touched.

## Adding what you have

- **This computer**: Sugaar checks it, shows what it found and saves only what you leave ticked. After that it reads it
  again when it opens and every six hours, like the other hosts, or when chosen on its page.
- **Another host**: with the agent (see below).
- **By hand**: with the search box, which suggests from all the products with published vulnerabilities. What is not listed
  can be added too: it is shown as "Not assessed", never as "0 vulnerabilities".
- **A CSV** with the columns `product`, `version` and `host`. It can also have `environment`, `exposure`, `seen` and `note`.

## Connecting hosts

**Hosts > Add a host > Another host** creates a code that works once. On the other host you install the
agent: a small program, of 3 to 9 MB depending on the system, that only reads versions and sends them. It does not need the whole Sugaar. The page of
the code has these same commands, ready to copy.

**Linux** with systemd, in a terminal:

```bash
curl -fL https://github.com/vcarulla/sugaar/releases/latest/download/sugaar-agent-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').tar.gz | tar xz
sudo ./sugaar-agent install
```

**macOS**, in the Terminal, without `sudo` and with the account that uses that Mac:

```bash
curl -fL https://github.com/vcarulla/sugaar/releases/latest/download/sugaar-agent-macos.tar.gz | tar xz
./sugaar-agent install
```

**Windows**, in PowerShell opened as administrator:

```powershell
curl.exe -fLo sugaar-agent.exe "https://github.com/vcarulla/sugaar/releases/latest/download/sugaar-agent-windows-$($env:PROCESSOR_ARCHITECTURE.ToLower()).exe"
.\sugaar-agent.exe install
```

It asks for the code. Once it is installed, you can delete the file you downloaded.

- **Without internet on that host**: download the file on another one, from the
  [latest version](https://github.com/vcarulla/sugaar/releases/latest), and copy it.
- **To see what it will report** before installing it, without sending anything: `./sugaar-agent show`.
- **To check the file**: `gh attestation verify <file> --repo vcarulla/sugaar`, with the file as it was downloaded.
- **To update it**: download it again and install it with a new code, from **New code** in Hosts.
- **To remove it**: `sugaar-agent uninstall`, with `sudo` on Linux and as administrator on Windows.
- **If you already have Sugaar there**, `sugaar agent` has the same commands.

The agent reports when it starts and every six hours, or as often as you choose in the settings or on the page of each host.

| System | What it reads |
|---|---|
| Linux | Ubuntu and Debian packages. With `--docker`, also the containers |
| Windows | The system build, which tells its patches, and the installed programs. With `--user-programs`, also those that each person installed only for them |
| macOS | The system, the applications and Homebrew. It reports while that account is signed in |

The other hosts must be able to reach port 8788 of the computer that runs Sugaar.

## The lists

They are downloaded automatically while the program is open.

| List | How often |
|---|---|
| Vulnerabilities (NVD) and confirmed exploitation (KEV) | 2 hours |
| Probability of exploitation (EPSS) and Ubuntu, Debian and Microsoft patches | 1 day |
| End of support and product index | 1 week |

Once encrypted, NVD takes up about 430 MB. In **Sources** you can turn off each list, download it from a copy of your own or
add sources, in CSV or CSAF 2.0. Yours add vulnerabilities or raise their priority, but never hide what the official
ones say. When they are updated is chosen in **Sugaar settings**.

## Servers without a desktop

A Linux server without a desktop has no key store: use `--key-file <path>`, on another disk or mounted by your secret
manager. The page only answers on that same computer. To see it from another one, use a tunnel, such as
`ssh -L 8787:127.0.0.1:8787 <server>`.

## Languages

English is the default. Spanish and Basque come with the program, and are added with one click in **Sugaar settings** > Add-ons. Any
other can be added there with a file: the format is in
[TRANSLATING.md](TRANSLATING.md). Each user picks theirs in **User settings**.
