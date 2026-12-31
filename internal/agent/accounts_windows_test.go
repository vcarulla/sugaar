package agent

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func TestServiceSID(t *testing.T) {
	s, err := serviceSID("TrustedInstaller") // the one that Windows itself uses
	if err != nil || s.String() != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" {
		t.Fatal(s, err)
	}
}

// On a key of its own: it is given and taken away, and what was there stays.
func TestChange(t *testing.T) {
	const path = `Software\SugaarTest`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path+`\inside`, registry.READ)
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	defer func() {
		if err := registry.DeleteKey(registry.CURRENT_USER, path+`\inside`); err != nil {
			t.Error(err)
		}
		if err := registry.DeleteKey(registry.CURRENT_USER, path); err != nil {
			t.Error(err)
		}
	}()
	read := func(p string) string {
		sd, err := windows.GetNamedSecurityInfo(`CURRENT_USER\`+p, windows.SE_REGISTRY_KEY, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	who, err := serviceSID("SugaarTest")
	if err != nil {
		t.Fatal(err)
	}
	x := windows.EXPLICIT_ACCESS{AccessPermissions: windows.KEY_READ, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.SUB_CONTAINERS_ONLY_INHERIT,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(who)}}
	before := read(path)
	if err := change(`CURRENT_USER\`+path, x); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + `\inside`} {
		if s := read(p); !strings.Contains(s, ";KR;;;"+who.String()) {
			t.Error(p, s)
		}
	}
	x.AccessMode = windows.REVOKE_ACCESS
	if err := change(`CURRENT_USER\`+path, x); err != nil {
		t.Fatal(err)
	}
	if s := read(path); strings.Contains(s, who.String()) || strings.Count(s, "(") != strings.Count(before, "(") {
		t.Error(before, s)
	}
	if s := read(path + `\inside`); strings.Contains(s, who.String()) {
		t.Error(s)
	}
}
