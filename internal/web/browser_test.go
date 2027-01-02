package web

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/log"
	traffic "github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/setup"
	"github.com/vcarulla/sugaar/internal/vault"
)

// tab is the page open in a real browser, used with real clicks and keys.
type tab struct {
	*client
	ctx  context.Context
	mu   sync.Mutex
	bad  []string // what went wrong inside the page without anyone asking
	step string
}

// openBrowser starts a Chrome without a window and with an empty profile: it does not touch the one of whoever runs this.
func openBrowser(t *testing.T) context.Context {
	if testing.Short() {
		t.Skip("it opens a browser")
	}
	options := []chromedp.ExecAllocatorOption{chromedp.WindowSize(1280, 900), chromedp.Flag("accept-lang", "en")}
	if os.Getenv("CI") != "" {
		// The machines of the CI do not allow the sandbox, and the first start may take more than half a minute.
		options = append(options, chromedp.NoSandbox, chromedp.StartTimeout(2*time.Minute))
	}
	ctx, end := chromedp.NewContext(context.Background(), chromedp.WithAllocatorOptions(options...))
	t.Cleanup(end)
	if err := chromedp.Do(ctx); errors.Is(err, exec.ErrNotFound) && os.Getenv("CI") == "" {
		t.Skip("Chrome is needed to try the page")
	} else if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// openTab opens a new Sugaar in a session of its own. The lists look downloaded, so that nothing goes to the internet.
func openTab(t *testing.T, browser context.Context) *tab {
	c := startTest(t)
	if err := vault.Stamp(t.Context(), c.s.b.Sources, "nvd", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	p := &tab{client: c}
	ctx, end := chromedp.NewContext(browser, chromedp.WithNewBrowserContext(), chromedp.WithListener(func(e any) {
		what := ""
		switch e := e.(type) {
		case *runtime.EventExceptionThrown:
			what = (&chromedp.ExceptionError{ExceptionDetails: e.ExceptionDetails}).Error()
		case *log.EventEntryAdded:
			// The answers with an error are shown to the person; the rest is a mistake of the page.
			if e.Entry.Level == "error" && e.Entry.Source != "network" {
				what = e.Entry.Text
			}
		case *traffic.EventRequestWillBeSent:
			if u := e.Request.URL; !strings.HasPrefix(u, "http://"+c.s.hosts[0]+"/") && !strings.HasPrefix(u, "data:") && !strings.HasPrefix(u, "blob:") {
				what = "it asks outside: " + u
			}
		}
		if what != "" {
			p.mu.Lock()
			p.bad = append(p.bad, p.step+": "+what)
			p.mu.Unlock()
		}
	}))
	t.Cleanup(end)
	p.ctx = ctx
	p.run(chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		_, err := cdp.Call(ctx, t, traffic.Enable, traffic.EnableParams{})
		_, other := cdp.Call(ctx, t, log.Enable, cdp.Empty{})
		return errors.Join(err, other)
	}))
	// Only now: a limit from the start would also close the browser.
	ctx, stop := context.WithTimeout(ctx, time.Minute)
	t.Cleanup(stop)
	p.ctx = ctx
	t.Cleanup(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, x := range p.bad {
			t.Error(x)
		}
	})
	return p
}

// enter creates the user from outside and opens the page already signed in.
func (p *tab) enter() {
	p.t.Helper()
	p.enrolled()
	p.open("/")
	p.write("#p-u", "ana")
	p.write("#p-c", testPassword)
	p.click("#gate .primary")
	p.until(`!document.body.classList.contains("signed-out")`)
}

func (p *tab) run(actions ...chromedp.Action[chromedp.Void]) {
	p.t.Helper()
	if err := chromedp.Do(p.ctx, actions...); err != nil {
		p.t.Fatalf("%s: %v", p.step, err)
	}
}

func (p *tab) at(step string) {
	p.mu.Lock()
	p.step = step
	p.mu.Unlock()
}

func (p *tab) open(path string) {
	p.t.Helper()
	p.at("opening " + path)
	p.run(chromedp.Navigate("http://" + p.s.hosts[0] + path))
}

// section goes to one and waits until it is painted.
func (p *tab) section(hash string) {
	p.t.Helper()
	p.at("going to #" + hash)
	p.eval(`document.querySelector("#main").replaceChildren(); if (location.hash === "#` + hash + `") paint(); else location.hash = "` + hash + `"`)
	p.until(`!!document.querySelector("#main h1") && !document.querySelector("#list:empty, #list[aria-busy=true]")`)
}

func (p *tab) click(selector string) {
	p.t.Helper()
	p.at("pressing " + selector)
	p.until(`(() => { const x = document.querySelector(` + strconv.Quote(selector) + `); return !!x && !x.disabled && x.getClientRects().length > 0; })()`)
	p.run(chromedp.Click(chromedp.CSS(selector)))
}

// write replaces what was in the field.
func (p *tab) write(selector, text string) {
	p.t.Helper()
	p.at("writing in " + selector)
	p.click(selector)
	p.eval(`document.querySelector(` + strconv.Quote(selector) + `).select()`)
	p.run(chromedp.KeyEvent(text))
}

func (p *tab) choose(selector, value string) {
	p.t.Helper()
	p.at("choosing in " + selector)
	p.until(`!!document.querySelector(` + strconv.Quote(selector) + `)`)
	p.eval(`{ const x = document.querySelector(` + strconv.Quote(selector) + `); x.value = ` + strconv.Quote(value) + `; for (const e of ["input", "change"]) x.dispatchEvent(new Event(e, { bubbles: true })); }`)
}

func (p *tab) eval(js string) {
	p.t.Helper()
	p.run(chromedp.Evaluate[chromedp.Void](js))
}

// read gives what an expression is worth in the page.
func read[T any](p *tab, js string) T {
	p.t.Helper()
	x, err := chromedp.Run(p.ctx, chromedp.Evaluate[T](js))
	if err != nil {
		p.t.Fatalf("%s: %v", p.step, err)
	}
	return x
}

func (p *tab) until(js string) {
	p.t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(30 * time.Millisecond) {
		if read[bool](p, js) {
			return
		}
		if time.Now().After(end) {
			p.t.Fatalf("%s: it did not happen: %s\nOn screen:\n%.1500s", p.step, js, p.text("body"))
		}
	}
}

func (p *tab) text(selector string) string {
	p.t.Helper()
	return read[string](p, `document.querySelector(`+strconv.Quote(selector)+`)?.innerText ?? ""`)
}

func (p *tab) shows(selector, text string) {
	p.t.Helper()
	p.until(`(document.querySelector(` + strconv.Quote(selector) + `)?.innerText ?? "").includes(` + strconv.Quote(text) + `)`)
}

func (p *tab) closed() {
	p.t.Helper()
	p.until(`!document.querySelector("dialog[open]")`)
}

// What a person does, from the first day on.
func TestInTheBrowser(t *testing.T) {
	browser := openBrowser(t)

	t.Run("signing up, out and in", func(t *testing.T) {
		p := openTab(t, browser)
		p.open("/#signup=" + p.s.access.pending())
		p.write("#p-u", "ana")
		p.write("#p-c", testPassword)
		p.write("#p-r", testPassword+"x")
		p.click("#gate .primary")
		p.shows("#gate .error", "The passwords do not match.")
		p.write("#p-r", testPassword)
		p.click("#gate .primary")
		p.shows("#main h1", "Which hosts do you want to watch?")
		if address := read[string](p, "location.href"); strings.Contains(address, "signup") {
			t.Error("the code stays in the address", address)
		}
		p.click("#account")
		p.click("#logout")
		p.until(`document.body.classList.contains("signed-out") && !!document.querySelector("#p-u") && !document.querySelector("#p-r")`)
		p.write("#p-u", "ana")
		p.write("#p-c", "this is not the one")
		p.click("#gate .primary")
		p.shows("#gate .error", "The user or the password is not correct.")
		p.write("#p-c", testPassword)
		p.click("#gate .primary")
		p.shows("#account", "ana")
	})

	t.Run("a product, from adding it to deleting it", func(t *testing.T) {
		p := openTab(t, browser)
		p.enter()
		p.section("inventory")
		p.click(`#main [data-inv="new"]`)
		p.write("#e-prod", "My Program")
		p.click("#e-list li:last-child")
		p.write("#e-version", "1.5")
		p.write("#e-component", "web-1")
		p.click("#e-version") // closes the suggestions
		p.click("#editor .primary")
		p.closed()
		p.shows("#main table", "My Program")
		// What is typed is text, never part of the page.
		p.click(`#main tbody [data-inv]`)
		p.click("#editor summary")
		p.write("#e-note", `<img src=x onerror="document.title='broken'">`)
		p.click("#editor .primary")
		p.closed()
		p.click(`#main tbody [data-inv]`)
		if note := read[string](p, `document.querySelector("#e-note").value`); !strings.HasPrefix(note, "<img") {
			t.Error("the note was not kept", note)
		}
		if read[bool](p, `!!document.querySelector("img[src=x]") || document.title === "broken"`) {
			t.Error("the note became part of the page")
		}
		p.click("#editor [data-delete]")
		p.shows("#editor [data-delete]", "again")
		if n := len(p.expect(200, "GET", "/api/state", "")["inventory"].([]any)); n != 1 {
			t.Error("deleted without confirming", n)
		}
		p.click("#editor [data-delete]")
		p.closed()
		p.shows("#main", "There is nothing to show.")
	})

	t.Run("checking this computer", func(t *testing.T) {
		p := openTab(t, browser)
		p.enter()
		review := func(platform string, uncatalogued ...string) string {
			p.s.reader = func(context.Context, string) (*report.Report, error) {
				r := &report.Report{Schema: report.Schema, Platform: platform, Notices: []msg.M{}, Scopes: []string{"os", "app"},
					Products: []report.Product{{Origin: "os", Name: "windows", Version: "10.0.26300.1", Active: true}}}
				for _, x := range uncatalogued {
					r.Products = append(r.Products, program("app/com.x."+x, x, "1.0", "x"))
				}
				return r, nil
			}
			p.eval("reviewThis()")
			p.shows("#editor", "Save and watch")
			s := p.text("#editor")
			p.click("#editor [data-close]")
			return s
		}
		const waiting, only = "still to be recognized", "Microsoft Store"
		if s := review("windows/amd64"); strings.Contains(s, waiting) || !strings.Contains(s, only) {
			t.Error(s)
		}
		if s := review("darwin/arm64", "Unheard"); !strings.Contains(s, waiting) || strings.Contains(s, only) {
			t.Error(s)
		}
	})

	t.Run("a system whose patches were not checked", func(t *testing.T) {
		p := openTab(t, browser)
		p.enter()
		p.s.reader = func(context.Context, string) (*report.Report, error) {
			return &report.Report{Schema: report.Schema, Platform: "windows/amd64", Notices: []msg.M{}, Scopes: []string{"os"},
				Place: &model.Place{Distro: "windows", Version: "10.0.26300", Packages: map[string]string{"windows": "10.0.26300.1"},
					Loose: map[string]report.Loose{}, Added: []string{}, Kernels: []string{}, Name: "Windows 11 Pro"}}, nil
		}
		p.expect(200, "POST", "/api/local/save", `{"host":"pc"}`)
		p.open("/?again#hosts?host=pc")
		p.shows("#main", "have not been checked yet")
		if s := p.text("#main"); strings.Contains(s, "Nothing pending") || strings.Contains(s, "It has all") {
			t.Error(s)
		}
		if err := vault.Stamp(t.Context(), p.s.b.Sources, "pkg:windows", "2026-Dec"); err != nil {
			t.Fatal(err)
		}
		p.open("/?later#hosts?host=pc")
		p.shows("#main", "It has all the Windows patches")
	})

	t.Run("deciding, and changing your mind", func(t *testing.T) {
		p := openTab(t, browser)
		p.enter()
		p.sample()
		p.open("/#vulnerabilities")
		p.shows("#list", "CVE-2026-9999")
		p.click("#list [data-cve]")
		p.shows("#card", "Where it affects you")
		p.click("#card [data-decide]")
		p.write("#e-reason", "It is not used")
		p.choose("#e-state", "accepted")
		p.click("#editor .primary")
		p.until(`!document.querySelector("#editor[open]") && S.decisions.length === 1`)
		p.open("/#vulnerabilities")
		p.until(`!!document.querySelector("#list") && !document.querySelector("#list [data-cve]") && !document.querySelector("#list[aria-busy=true]")`)
		p.click("#f-decided")
		p.shows("#list", "CVE-2026-9999")
		p.section("decisions")
		p.shows("#main table", "It is not used")
		p.click("#main tbody [data-mark]")
		p.click(`[data-batch="delete"]`)
		p.click(`[data-batch="delete"]`)
		p.until(`S.decisions.length === 0`)
		p.section("vulnerabilities")
		p.shows("#list", "CVE-2026-9999")
	})

	t.Run("what was fixed, and how often a host reports", func(t *testing.T) {
		p := openTab(t, browser)
		p.enter()
		p.s.NoUpdate()
		p.patch("ubuntu:24.04", "openssl", "CVE-2026-0001", "3.0.13-0ubuntu3.1")
		e := p.host("web-1")
		e.join()
		i := example()
		e.expect(204, channel.ReportPath, i)
		i.Place.Packages["openssl"] = "3.0.13-0ubuntu3.1"
		e.expect(204, channel.ReportPath, i)
		p.open("/?again#hosts?host=web-1")
		p.shows("#main", "from 3.0.13-0ubuntu3 to 3.0.13-0ubuntu3.1")
		p.shows("#main", "Its agent is from an earlier version")
		if _, err := p.s.b.ExecContext(t.Context(), "UPDATE pace SET listens=1"); err != nil {
			t.Fatal(err)
		}
		p.open("/?later#hosts?host=web-1")
		p.click(`[data-setting="pace-web-1"]`)
		p.choose("#e-every", "60")
		p.click("#editor .primary")
		p.closed()
		p.shows("#main", "every hour")
		p.click(`[data-ask="web-1"]`)
		p.shows("#main", "Report asked for")
		p.section("settings")
		p.click(`[data-setting="reports"]`)
		p.choose("#e-reports", "720")
		p.click("#editor .primary")
		p.closed()
		p.shows("#main", "every 12 hours")
		for _, width := range []int64{1280, 390} {
			p.run(chromedp.EmulateViewport(width, 844))
			for _, s := range []string{"hosts", "hosts?host=web-1", "changes", "settings"} {
				p.section(s)
				p.sound(s, width)
			}
		}
		p.section("changes")
		p.click("#main table details summary")
		p.click(`#main table [data-cve="CVE-2026-0001"]`)
		p.shows("#card", "CVE-2026-0001")
	})

	t.Run("changing the options", func(t *testing.T) {
		p := openTab(t, browser)
		p.enter()
		p.section("account")
		p.click(`[data-setting="look"]`)
		p.choose("#editor select", "dark")
		p.click("#editor .primary")
		p.closed()
		p.until(`document.documentElement.dataset.theme === "dark"`)
		p.section("settings")
		p.click(`[data-setting="languages"]`) // in the window, and with one click
		p.click(`#editor [data-include="es"]`)
		p.shows("#y-done", "Language added.")
		p.click("#editor .primary[data-close]")
		p.closed()
		p.click(`[data-setting="language:remove:es"]`)
		p.click(`[data-setting="language:remove:es"]`)
		p.click(`[data-setting="language:add:es"]`)
		p.until(`languages.some((l) => l.code === "es")`)
		p.click(`[data-setting="languages"]`)
		p.click("#editor .primary[data-close]")
		p.closed()
		p.section("account")
		p.click(`[data-setting="language"]`)
		p.choose("#y-code", "es")
		p.click("#editor .primary")
		p.closed()
		p.shows("#nav", "Vulnerabilidades")
		// It is still there on the next visit.
		p.open("/")
		p.shows("#nav", "Vulnerabilidades")
		p.until(`document.documentElement.dataset.theme === "dark" && document.documentElement.lang === "es"`)
	})

	t.Run("the commands to connect a host", func(t *testing.T) {
		p := openTab(t, browser)
		p.enter()
		for _, width := range []int64{390, 1280} {
			p.run(chromedp.EmulateViewport(width, 844))
			p.section("hosts")
			p.eval(`connect("web-1")`)
			p.eval(`$("#g-d").value = "127.0.0.1"; if (!$("#g-p").readOnly) $("#g-p").value = ` + strconv.Itoa(freePort(t)))
			p.click("#editor .primary")
			p.shows("#g-install", "Windows")
			p.sound("the code", width)
			for system, x := range map[string]struct{ id, install, option string }{
				"linux": {"linux", "sudo ./sugaar-agent install", "--docker"}, "darwin": {"macos", "./sugaar-agent install", ""},
				"windows": {"windows", `.\sugaar-agent.exe install`, "--user-programs"}} {
				p.click(`[data-system="` + x.id + `"]`)
				p.shows("#g-install", x.install)
				if s := p.text("#g-install"); strings.Contains(s, x.install+" --") {
					t.Error("an option that was not chosen:", s)
				}
				if x.option != "" {
					p.click("#g-extra")
					p.shows("#g-install", x.install+" "+x.option)
				}
				p.sound("the commands for "+x.id, width)
				// What the page links to is what gets published.
				for _, chip := range []string{"amd64", "arm64"} {
					p.until(`!!document.querySelector('#g-install a[href$="/releases/latest/download/` + setup.AgentFile(system, chip) + `"]')`)
				}
			}
			p.click("#editor .primary[data-close]")
			p.closed()
		}
	})

	t.Run("a new version, from the announcement to the restart", func(t *testing.T) {
		p := openTab(t, browser)
		p.s.Program("0.1.3", "")
		p.s.SelfUpdate(func() error { p.s.Program("0.2.0", ""); return nil })
		p.s.OnQuit(func() {})
		problem := errors.New("no space")
		p.s.upgrade.get = func(context.Context, string, string) ([]byte, error) { return nil, problem }
		p.s.upgrade.install = func(context.Context, string, []byte) error { return nil }
		if err := p.s.saveReleases(t.Context(), []feeds.Release{{Version: "0.2.0"}}); err != nil {
			t.Fatal(err)
		}
		p.enter()
		p.section("about")
		p.shows("#main", "Sugaar 0.2.0 is available.")
		for _, width := range []int64{1280, 390} {
			p.run(chromedp.EmulateViewport(width, 844))
			p.sound("about", width)
		}
		p.click(`[data-program="update"]`)
		p.shows("#main", "It could not be updated: no space")
		p.shows("#main", "Get it on GitHub")
		problem = nil
		p.click(`[data-program="update"]`)
		p.shows("#main", "Sugaar 0.2.0 is installed.")
		p.click(`[data-program="restart"]`)
		p.shows("#program", "0.2.0")
	})

	// It was never shown: the page read another name than the one the program sent.
	t.Run("a port that is taken", func(t *testing.T) {
		p := openTab(t, browser)
		p.enter()
		o, err := net.Listen("tcp4", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer o.Close()
		port := strconv.Itoa(o.Addr().(*net.TCPAddr).Port)
		p.section("hosts")
		p.click(`#main [data-add=""]`)
		p.click(`#editor [data-add="other"]`)
		p.write("#g-e", "web-1")
		p.write("#g-d", "10.0.0.1")
		p.write("#g-p", port)
		p.click("#editor .primary")
		p.shows("#editor .error", "Port "+port+" could not be opened.")
		p.open("/?again#hosts")
		p.shows("#main", "Port "+port+" could not be opened.")
	})

	t.Run("opening with the computer, and closing", func(t *testing.T) {
		p := openTab(t, browser)
		on, closed := false, make(chan struct{})
		p.s.startup = startup{func() bool { return true }, func() bool { return on }, func(x bool) error { on = x; return nil }}
		p.s.OnQuit(func() { close(closed) })
		p.enter()
		p.section("settings")
		p.click(`[data-setting="startup"]`)
		p.shows("#main", "Yes, when you sign in to the computer.")
		p.click(`[data-setting="startup"]`)
		p.until(`S.settings.startup === false`)
		p.click("#account")
		p.click("#quit")
		p.shows("#quit", "Click again to close")
		select {
		case <-closed:
			t.Fatal("closed without confirming")
		default:
		}
		p.click("#quit")
		p.shows("#main", "Sugaar is closed")
		<-closed
	})

	t.Run("every section and window, also on a phone", func(t *testing.T) {
		p := openTab(t, browser)
		p.enter()
		p.sample()
		p.open("/?again")
		p.until(`typeof S !== "undefined" && !!S`)
		sections := read[[]string](p, `[...Object.keys(VIEWS), "hosts?host=web-1"]`)
		if len(sections) < 10 {
			t.Fatal(sections)
		}
		for _, width := range []int64{1280, 390} {
			p.run(chromedp.EmulateViewport(width, 844))
			for _, s := range sections {
				p.section(s)
				p.sound(s, width)
				// The buttons that open a window, each kind once.
				buttons := read[[]string](p, `[...new Map([...document.querySelectorAll("#main :is([data-add], [data-inv], [data-dec], [data-cve], [data-source], [data-custom], [data-setting], [data-env='new'], [data-env='rename'], #import)")]
					.filter((b) => b.dataset.add !== "present" && !b.dataset.setting?.includes(":")).map((b) => { const [k, v] = Object.entries(b.dataset)[0] ?? ["id", b.id];
					return [["setting", "source", "env"].includes(k) ? k + v : k, k === "id" ? "#" + v : "[data-" + k + "=" + CSS.escape(v).replace(/^$/, '""') + "]"]; })).values()]`)
				for _, b := range buttons {
					p.click("#main " + b)
					p.until(`!!document.querySelector("dialog[open] :is(h2, h3)")`)
					p.sound(s+" "+b, width)
					p.eval(`document.querySelector("dialog[open]").close()`)
				}
			}
		}
	})
}

// sample leaves a product with a vulnerability.
func (p *tab) sample() {
	p.t.Helper()
	p.expect(200, "POST", "/api/inventory", `{"row":{"product":"unlisted:My Program","version":"1","component":"web-1","environment":"HOME","exposure":"internal","seen":"2026-01-01","note":"","origin":""}}`)
	p.expect(200, "POST", "/api/sources/custom", `{"name":"Supplier","format":"csv","text":"cve,product,versions,note\nCVE-2026-9999,My Program,< 2,look"}`)
}

// sound: nothing that only a mistake would show, and nothing that has to be scrolled sideways.
func (p *tab) sound(where string, width int64) {
	p.t.Helper()
	strange := read[string](p, `(() => {
		const d = document.querySelector("dialog[open]") ?? document.querySelector("#main");
		const text = d.innerText.match(/.{0,30}(undefined|NaN|\[object |\bnull\b).{0,30}/)?.[0];
		if (text) return "it says «" + text + "»";
		const page = document.documentElement;
		if (page.scrollWidth > page.clientWidth + 1) {
			const x = [...document.querySelectorAll("body *")].find((e) => e.getClientRects().length && e.getBoundingClientRect().right > page.clientWidth + 1);
			return "it is wider than the screen: " + page.scrollWidth + " " + (x?.outerHTML.slice(0, 160) ?? "");
		}
		if (d.scrollWidth > d.clientWidth + 1) {
			const x = [...d.querySelectorAll("*")].filter((e) => e.getBoundingClientRect().right > d.getBoundingClientRect().right).at(-1);
			return "its content is wider: " + d.scrollWidth + " of " + d.clientWidth + " " + (x?.outerHTML.slice(0, 160) ?? "");
		}
		return "";
	})()`)
	if strange != "" {
		p.t.Errorf("%s at %d: %s", where, width, strange)
	}
}

func TestDisconnectWindow(t *testing.T) {
	p := openTab(t, openBrowser(t))
	p.enter()
	e := p.host("h1")
	e.join()
	e.expect(204, channel.ReportPath, example())
	p.at("loading the page again")
	p.eval(`location.reload()`)
	p.until(`!!document.querySelector("#main h1") && S?.agents?.list.length === 1`)
	p.section("hosts?host=h1") // the report leaves out what an honest agent always sends
	p.section("summary")
	p.section("hosts")
	p.at("disconnecting")
	p.until(`!!document.querySelector("[data-remove=h1]")`)
	p.click("[data-remove=h1]")
	p.until(`document.querySelector("#editor").open && document.querySelector("#editor").textContent.includes("2 products")`)
	p.click("#editor [name=data]")
	p.click("#editor .primary")
	p.until(`!document.querySelector("#editor").open && !S.agents.list.length && !S.inventory.length`)
}
