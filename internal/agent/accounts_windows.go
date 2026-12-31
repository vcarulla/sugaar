package agent

import (
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/vcarulla/sugaar/internal/report"
)

// serviceSID is the name that Windows gives a service for the permissions. It depends only on what it is called,
// so it can also be taken away once the service is gone.
func serviceSID(name string) (*windows.SID, error) {
	b, _ := binary.Append(nil, binary.LittleEndian, utf16.Encode([]rune(strings.ToUpper(name))))
	h, s := sha1.Sum(b), "S-1-5-80"
	for n := 0; n < len(h); n += 4 {
		s += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(h[n:]))
	}
	return windows.StringToSid(s)
}

// allowAccounts lets the service, and no other, read the list of programs of each person who is signed in, or
// stops letting it. Nothing else of theirs.
func allowAccounts(yes bool) error {
	who, err := serviceSID(service)
	if err != nil {
		return err
	}
	x := windows.EXPLICIT_ACCESS{AccessPermissions: windows.KEY_READ, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.SUB_CONTAINERS_ONLY_INHERIT,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP, TrusteeValue: windows.TrusteeValueFromSID(who)}}
	if !yes {
		x.AccessMode = windows.REVOKE_ACCESS
	}
	signedIn, _, err := report.Accounts()
	errs := []error{err}
	for _, a := range signedIn {
		if err := change(`USERS\`+report.UninstallOf(a), x); !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) { // they installed nothing
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// change adds to the permissions of a registry key, or removes from them, and leaves the rest as it was.
func change(key string, x windows.EXPLICIT_ACCESS) error {
	sd, err := windows.GetNamedSecurityInfo(key, windows.SE_REGISTRY_KEY, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	before, _, err := sd.DACL()
	if err != nil {
		return err
	}
	after, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{x}, before)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(key, windows.SE_REGISTRY_KEY, windows.DACL_SECURITY_INFORMATION, nil, nil, after, nil)
}
