package report

import (
	"strings"
	"testing"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func TestShortText(t *testing.T) {
	const path = `Software\SugaarTestText`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		k.Close()
		if err := registry.DeleteKey(registry.CURRENT_USER, path); err != nil {
			t.Error(err)
		}
	}()
	if err := k.SetStringValue("good", "Año 7.1"); err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringValue("long", strings.Repeat("x", 1<<20)); err != nil {
		t.Fatal(err)
	}
	if err := k.SetDWordValue("number", 7); err != nil {
		t.Fatal(err)
	}
	half := []uint16{'a', 0xD800, 'b', 0} // half a character
	name, err := windows.UTF16PtrFromString("half")
	if err != nil {
		t.Fatal(err)
	}
	set := windows.NewLazySystemDLL("advapi32.dll").NewProc("RegSetValueExW")
	if r, _, _ := set.Call(uintptr(k), uintptr(unsafe.Pointer(name)), 0, registry.SZ, uintptr(unsafe.Pointer(&half[0])), 8); r != 0 {
		t.Fatal(r)
	}
	for name, want := range map[string]string{"good": "Año 7.1", "long": "", "number": "", "missing": ""} {
		if s := shortText(k, name); s != want {
			t.Errorf("%s: %.40q", name, s)
		}
	}
	if s := shortText(k, "half"); !utf8.ValidString(s) || !strings.HasPrefix(s, "a") || !strings.HasSuffix(s, "b") {
		t.Errorf("%q", s)
	}
}
