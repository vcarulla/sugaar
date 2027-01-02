package feeds

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDigestOf(t *testing.T) {
	sum := strings.Repeat("aB", 32)
	whole := func(tag, name, digest, more string) string {
		return `{"tag_name":"` + tag + `"` + more + `,"assets":[{"name":"other","digest":"sha256:00"},{"name":"` + name + `","digest":"` + digest + `"}]}`
	}
	if s, err := digestOf([]byte(whole("v0.1.3", "a.dmg", "sha256:"+sum, "")), "0.1.3", "a.dmg"); err != nil || s != strings.ToLower(sum) {
		t.Error(s, err)
	}
	for what, x := range map[string]string{
		"another version": whole("v0.1.2", "a.dmg", "sha256:"+sum, ""), "a draft": whole("v0.1.3", "a.dmg", "sha256:"+sum, `,"draft":true`),
		"another file": whole("v0.1.3", "b.dmg", "sha256:"+sum, ""), "no fingerprint": whole("v0.1.3", "a.dmg", "", ""),
		"another kind": whole("v0.1.3", "a.dmg", "md5:"+sum, ""), "short": whole("v0.1.3", "a.dmg", "sha256:abcd", ""), "not JSON": "<html>", "empty": "{}",
	} {
		if s, err := digestOf([]byte(x), "0.1.3", "a.dmg"); err == nil {
			t.Error(what, s)
		}
	}
}

func TestInstallerRedirects(t *testing.T) {
	for address, good := range map[string]bool{
		"https://release-assets.githubusercontent.com/x": true, "https://github.com/x": true, "http://github.com/x": false,
		"https://githubusercontent.com.bad.example/x": false, "https://badgithubusercontent.com/x": false, "https://bad.example/x": false,
	} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		if err := installerClient.CheckRedirect(&http.Request{URL: u}, nil); (err == nil) != good {
			t.Error(address, err)
		}
	}
}
