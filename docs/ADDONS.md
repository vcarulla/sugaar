# Add-ons

There are none published yet. This is how to write one.

An add-on is something optional that Sugaar does not need to know about. It lives in its own folder and is not in the
program unless it is included when building it. Then it is off until someone adds it in the settings. There are no files to download or run from elsewhere: whoever
could swap one would control Sugaar.

## Including one

`go run ./cmd/package` asks which ones to include in the installers. By hand, build with its tag: `go build -tags <id> ./cmd/sugaar`. Several are separated by commas. Without tags there are none, and
the settings do not mention them. Each tag is in a file in `addons/`, called `addons/with_<id>.go`.

Before going back to a program without it, remove it in the settings: otherwise what it kept stays, encrypted, in your data.

## Writing one

1. Create `addons/<id>/` with a type that meets `web.Addon` (`internal/web/addons.go`), and call `web.Register` from `init`.
2. Include it from `addons/with_<id>.go`, with the build tag `<id>`.
3. Write its `page.js`, which calls `ADDONS.add("<id>", { panel, actions })`. A button with `data-setting="<id>:<action>"` runs
   that action.

`AddonHost` is all it gets:

- `Look` gives the vulnerabilities, reports and problems, as the page sees them.
- `Tx` gives its own encrypted storage. It cannot reach that of the others, and it is deleted when the add-on is removed.
- `Keep.Log` records in the log what a person changed.

This keeps the code tidy, but it is not a wall: an add-on is part of the program, so review it like the rest.

## Rules

- Check every value again on the server, also what the page already limits.
- `State` reaches the page: never put a secret in it. No error may carry one either.
- Texts are written in English, inside `msg.T`, `msg.E` or `t()`, and translated like the others ([TRANSLATING.md](TRANSLATING.md)).
