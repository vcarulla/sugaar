package intake

import (
	"fmt"
	"os"
	"testing"

	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/vault"
)

// With SUGAAR_DATA=<test folder> and SUGAAR_KEY=<file> it recognizes what is installed on this Mac.
func TestMacReal(t *testing.T) {
	folder := os.Getenv("SUGAAR_DATA")
	if folder == "" {
		t.Skip("no data")
	}
	b, err := vault.Open(t.Context(), folder, vault.NewKeyring(folder, os.Getenv("SUGAAR_KEY")))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	i, err := report.Read(t.Context(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := Resolve(t.Context(), b, i, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range i.Products {
		fmt.Println(p.Origin, "|", p.Title, "|", p.Version, "|", p.Name, "|", p.Hints)
	}
	fmt.Println("NO:", i.Uncatalogued, "\nNOTICES:", i.Notices, i.Scopes)
}
