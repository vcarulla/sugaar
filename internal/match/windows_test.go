package match

import (
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/vault"
)

func TestWindowsMissingPatches(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	b, err := vault.Open(t.Context(), dir, vault.NewKeyring(dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	// October had no hotpatch; November and December did.
	for _, r := range [][3]string{{"CVE-1", "9445", "9445"}, {"CVE-2", "9974", "9911"}, {"CVE-3", "10248", "10185"}} {
		for n, f := range []string{"windows", "windows-hotpatch"} {
			if _, err := b.Sources.Exec("INSERT INTO pkg_rule VALUES('windows:10.0.26100', ?, ?, ?, 0)", r[0], f, "10.0.26100."+r[n+1]); err != nil {
				t.Fatal(err)
			}
		}
	}
	for ubr, want := range map[string]int{"9000": 3, "9445": 2, "9911": 1, "9974": 1, "10000": 1, "10185": 0, "10248": 0, "10300": 0} {
		l := model.Place{Distro: "windows", Version: "10.0.26100", Packages: map[string]string{"windows": "10.0.26100." + ubr}}
		fs, err := missingPatches(t.Context(), b, l)
		if err != nil || len(fs) != want {
			t.Errorf("%s: %d instead of %d (%v) %v", ubr, len(fs), want, err, fs)
		}
	}
}
