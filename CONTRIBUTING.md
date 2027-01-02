# Contributing

Thank you for looking into it. Reports of what does not work are as useful as code.
English and Spanish are both fine.

> [!IMPORTANT]
> Never paste a real inventory, host names, addresses, enrollment codes or keys here: everything on this site is public.
> Invent an example. If what you found is a vulnerability of Sugaar, [report it in private](SECURITY.md).

## Reporting something

- **An error**: what you did, what you expected and what happened, with the output of `sugaar version`.
- **A vulnerability that should not be there, or one that is missing**: the product, its exact version and the CVE. A link to
  the vendor's notice helps a lot.
- **An idea**: tell the problem before the solution.

## Changing the code

Open an issue first if the change is large. You need the Go version of `go.mod`, and Chrome for the tests of the page.

```bash
git config core.hooksPath .githooks      # checks the message and the tests before publishing
go run ./cmd/sugaar --data /tmp/sugaar-test --port 8790
go vet ./... && go test ./...
```

- **Every fix comes with a test** that fails without it. If it cannot be automatic, note how it was checked in
  [CHECKS.md](docs/CHECKS.md).
- **Everything that comes from outside is checked on the server**: what is typed, imported, downloaded or reported.
- **New code keeps the quality of what is there**: one subject per file, nothing written twice, no wider permissions than it
  needs.
- **Every change checks the documents**: README, FAQ, GUIDE, SECURITY (which also covers privacy), CHECKS and CHANGELOG, and those
  in Spanish. If one no longer says what the program does, it is fixed in the same change.
- **New dependencies need a good reason.** There are few on purpose.
- Texts for people go inside `msg.T`, `msg.E` or `t()`. After changing one, run `SUGAAR_UPDATE=1 go test ./internal/i18n`
  and add its Spanish in `internal/i18n/locales/es.json`. If you do not speak it, say so and someone will.
- To change a database, add a step at the end of its list. Never edit an earlier one.
- Changing a rule of priority needs a measurement: see [PRIORITIES.md](docs/PRIORITIES.md).
- Messages follow [Conventional Commits](https://www.conventionalcommits.org).
- Using an AI is fine. You answer for what you send: read it, understand it and try it.

By contributing, you agree that your work is published under the [AGPL-3.0](LICENSE).

Be kind. Whoever insults or harasses others is out.

## Where things are

```
cmd/sugaar/          the program and its commands
cmd/sugaar-agent/    the small program for the other hosts
cmd/package/         makes the installers
addons/              optional parts, turned off until someone adds them
internal/version/    order of versions and affected ranges
internal/catalog/    known products and their names in each source
internal/vault/      encrypted database and its key
internal/feeds/      download of the public lists
internal/model/      inventory, decisions, hosts and import
internal/match/      findings, priority, groups and end of support
internal/report/     what an agent reads, and how it is checked
internal/intake/     what Sugaar does with a report: names, oddities and saving
internal/channel/    encrypted connection between agents and server
internal/agent/      sending, and installation as a service
internal/agentcli/   its commands
internal/terminal/   messages and questions in a terminal
internal/msg/        the texts people read
internal/i18n/       languages
internal/web/        server, sign-in and page
internal/setup/      installation with its icon, for each system
internal/tray/       icon next to the clock
```
