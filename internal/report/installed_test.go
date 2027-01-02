package report

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestInstalledName(t *testing.T) {
	for name, wanted := range map[string]string{
		"7-Zip 24.08 (x64)":                                            "7-Zip|24.08",
		"WinRAR 7.01 (64-bit)":                                         "WinRAR|7.01",
		"Mozilla Firefox (x64 es-AR)":                                  "Mozilla Firefox|1.2.3",
		"Notepad++ (64-bit x64)":                                       "Notepad++|1.2.3",
		"PuTTY release 0.81 (64-bit)":                                  "PuTTY|0.81",
		"Python 3.12.1 (64-bit)":                                       "Python|3.12.1",
		"OpenVPN 2.6.12-I001 amd64":                                    "OpenVPN|2.6.12",
		"Wireshark 4.4.2 x64":                                          "Wireshark|4.4.2",
		"Microsoft .NET Runtime - 8.0.11 (x64)":                        "Microsoft .NET Runtime|8.0.11",
		"Microsoft Visual Studio Code (User)":                          "Microsoft Visual Studio Code|1.2.3",
		"Microsoft Visual C++ 2013 Redistributable (x64) - 12.0.40664": "Microsoft Visual C++ 2013 Redistributable|12.0.40664",
		"VLC media player":                                             "VLC media player|1.2.3",
		"  odd   spaces ":                                              "odd spaces|1.2.3",
	} {
		title, version := (installed{Name: name, Version: "1.2.3"}).program()
		if s := title + "|" + version; s != wanted {
			t.Errorf("%q: %q", name, s)
		}
	}
}

func TestInstalledPrograms(t *testing.T) {
	i := &Report{Schema: Schema}
	i.installedPrograms([]installed{
		{Key: "a", Name: "7-Zip 24.08 (x64)", Publisher: "Igor Pavlov"},
		{Key: "b", Name: "7-Zip 23.01", Publisher: "Igor Pavlov"}, // the oldest counts
		{Key: "c", Name: "7-Zip 22.00", User: ownProgram},
		{Key: "Steam App 367520", Name: "Hollow Knight"},
		{Key: "{X}.KB2151757", Name: "Security Update", Version: "1"},
		{Key: "d"},
		{Key: "e", Name: "No version"},
		{Key: "f", Name: "８番出口", Version: "1.0"},
		{Key: "g", Name: "bad\x00name", Version: "1.0"},
		{Key: "h", Name: strings.Repeat("long", 100), Version: "1.0"},
		{Key: "i", Name: "Etcher", Version: "2.1.4", Publisher: "Balena Ltd. <hello@balena.io>", URL: "https://www.etcher.io/x"},
	}, true, true)
	if err := i.Validate(); err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, p := range i.Products {
		s = append(s, p.Origin+" "+p.Version)
	}
	if x := strings.Join(s, ", "); x != "win/7-zip 23.01, win/7-zip#user 22.00, win/etcher 2.1.4" {
		t.Error(x)
	}
	if h := i.Products[2].Hints; !slices.Equal(h, []string{"balena", "etcher"}) {
		t.Error(h)
	}
	if len(i.Notices) != 1 || i.Notices[0].Args["n"] != 4 || !slices.Equal(i.Scopes, []string{ScopeWindows, ScopeAccounts}) {
		t.Error(i.Notices, i.Scopes)
	}
	// Half a list does not say that the rest was uninstalled.
	i = &Report{Schema: Schema}
	if i.installedPrograms(nil, false, false); len(i.Scopes) > 0 {
		t.Error(i.Scopes)
	}
	// Someone who fills their own list does not hide what is installed for everyone, nor what is of others.
	xs := []installed{}
	for n := range maxApps + 5 {
		xs = append(xs, installed{Key: "b", Name: fmt.Sprint("Mine x", n), Version: "1.0", User: "one"})
	}
	xs = append(xs, installed{Key: "a", Name: "Shared", Version: "1.0"}, installed{Key: "c", Name: "Other", Version: "1.0", User: "two"},
		installed{Key: "d", Name: "Tool", Version: "2.0", Publisher: "Maker", User: "two"})
	for n := range 20 { // the same program, with another name and maker
		xs = append([]installed{{Key: "d", Name: "Tool ☃", Version: "0.1", Publisher: fmt.Sprint("fake", n), User: "one"}}, xs...)
		xs = append(xs, installed{Key: "d", Name: "Tool", Version: "0.1", Publisher: fmt.Sprint("fake", n), User: "one"})
	}
	i = &Report{Schema: Schema}
	i.installedPrograms(xs, true, true)
	has := func(o string) bool {
		return slices.ContainsFunc(i.Products, func(p Product) bool { return p.Origin == o })
	}
	if !slices.Equal(i.Scopes, []string{ScopeWindows}) || !has("win/shared") || !has("win/other"+mark("two")) || len(i.Products) != maxOwn+3 || i.Validate() != nil {
		t.Error(i.Scopes, len(i.Products), i.Validate())
	}
	n := slices.IndexFunc(i.Products, func(p Product) bool { return p.Origin == "win/tool"+mark("two") })
	if n < 0 || i.Products[n].Title != "Tool" || i.Products[n].Version != "2.0" || !slices.Equal(i.Products[n].Hints, []string{"maker"}) {
		t.Error("someone else changed it", n)
	}
	if s, _ := ScopeOf("win/tool" + mark("two")); s != ScopeAccounts || mark(ownProgram) != "#user" {
		t.Error(s)
	}
	if short("bad \xed\xa0\x80", 200) {
		t.Error("text that JSON would change")
	}
	for o, want := range map[string]string{"win/x": "win", "win/x#user": "win-user", "app/x#user": "app", "docker/a#b": "docker"} {
		if s, detail := ScopeOf(o); s != want || !detail {
			t.Error(o, s)
		}
	}
	if _, detail := ScopeOf("os"); detail {
		t.Error("the system has no detail")
	}
}
