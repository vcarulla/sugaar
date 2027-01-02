# Security

## Reporting a vulnerability

Please do it in private: on GitHub, open the **Security** tab of this repository and choose **Report a vulnerability**.
Do not open a public issue. Leave out real inventories, enrollment codes and keys: an invented example is enough.

Only the latest version gets fixes. This is a project kept by one person, without a guaranteed answer time.

## What it protects

- **Data on disk**: both databases, with their auxiliary files, are encrypted with AES-256-XTS. The key is created at
  random and kept in the system's key store (Keychain, Credential Manager or Secret Service). A copy of the database is
  useless without its key.
- **Network**: the interface only listens on `127.0.0.1`. It rejects requests with another host name or from other sites.
- **Access**: passwords with Argon2id, a growing wait after several failures (30 seconds at most, so nobody can lock the
  owner out for long), and sessions that end after 2 hours without use (from 15 minutes to 8 hours, in the settings), or
  12 hours at most. Every request needs the cookie and a separate token.
- **First user**: can only be created with the single-use code the program shows.
- **Agents**: they report through another port, closed until the first enrollment code is created, which gives no access to the
  interface and rejects internet addresses. TLS 1.3 with one certificate per host: each end checks the fingerprint of the
  other. The enrollment code works once and expires in 10 minutes. Identities are renewed automatically every 90 days.
- **A compromised agent** can only lie about its own host. The server can only tell it when to report, and it cannot read data from the server. To
  keep it from using up the memory or the disk, there are limits on the size of a report, how many it can send, how many
  products a host can have, how many times the same one, and how many of its vulnerabilities are kept. If any is reached,
  Sugaar says so.
  Reports are fully validated before they are saved. Anything unusual is flagged, but a careful liar is not detected.
- **The agent service** runs without privileges: on Linux, as a disposable, isolated user; on Windows, as the
  LocalService account. On a Mac it uses the account of whoever installs it, without administrator rights. It is a program of
  its own, without the page, the lists or the database, so there is less to attack on each host. It is not signed yet: how to
  check the file is in the [guide](docs/GUIDE.md#connecting-hosts).
- **Log**: changes to the inventory, the decisions, the hosts, the sources and the settings save who made them, in the
  same transaction. How each person looks at the page (language, columns) and asking for an update are not recorded.
- **Privacy**: by itself, Sugaar only asks the internet for complete public lists, and they are compared on your computer. The
  requests carry no hosts, products or versions; they only reveal which Ubuntu versions there are, and whether there is
  Debian or Windows. The sources you add by address and the add-ons connect only where you tell them.
- **Downloads**: only over HTTPS and without following redirects to another site. Sugaar rejects anything incomplete,
  anything that does not match the NVD checksum, and sudden changes, which a person has to accept. Every new file is
  recorded with its SHA-256 fingerprint.
- **Updating itself**: only when a person asks, and only to a later version published in this repository. The installer must match
  the SHA-256 that GitHub keeps for it, and say that it is that version, before it replaces the program. This protects from a
  damaged or swapped download, not from someone who could publish here: the installers are not signed yet. A program built from
  the source does not update itself.
- **Texts**: everything that is typed, imported or reported by a host has a maximum length, loses its invisible
  characters and is shown as text. The page only runs its own code.
- **Custom sources**: they can only add vulnerabilities or raise priorities. They have limits on size, notices and ranges,
  and Sugaar asks before using one that changes things a lot. Changing any source is recorded in the log.
- **Language files**: they only contain text. A file with links, images or any formatting that is not in the original is
  rejected.

## What it does not protect

- **A source altered at its origin**, if the change is small or gradual. The NVD checksums come from the same site as the
  files, and the other lists are downloaded without checking a checksum or a signature.
- **A computer that is on and taken over**: whoever controls the user's account can read the key from the key store and the
  memory of the program. Encryption helps against the theft of the disk or of a copy.
- **Folders chosen by hand on Windows**: a folder that already exists keeps its permissions, and the data inside gets them
  too. It is encrypted, but choose one that only you can open. The key file is always created private, and is rejected if
  others can open it.
- **Tampering**: encryption hides the data, but does not detect whether someone modified the file.
- **The network**: it does not use HTTPS because nothing leaves the computer. Do not publish it behind a proxy.
- **`sugaar-agent install --docker`** adds the service to the docker group, which is equivalent to administrator. The agent only
  makes read requests, but whoever compromised it would have that access.
- The log can be modified by anyone who has the key of the database. When you export it, Sugaar warns if actions are
  missing, not if a text was changed.

If the key is lost, the data cannot be recovered: keep the one `sugaar key show` gives you.
