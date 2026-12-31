package feeds

import (
	"context"
	"testing"

	"github.com/vcarulla/sugaar/internal/msg"
)

func TestOffline(t *testing.T) {
	b := openBase(t)
	before := fetch
	defer func() { fetch = before }()
	fetch = func(context.Context, string) ([]byte, error) { return nil, about("x", ErrOffline) }
	p := Request{Notify: func(msg.M) {}, Progress: func(int, int) {}}
	errs, err := Update(t.Context(), b, p)
	if err != nil || len(errs) != 1 || errs[0].String() != NoInternet.String() {
		t.Fatal(errs, err)
	}
	var n int
	if err := b.QueryRowContext(t.Context(), "SELECT count(*) FROM meta").Scan(&n); err != nil || n != 0 {
		t.Error("something was marked as downloaded", n, err)
	}
}

func TestRecognizeSkipsWhatCannotBeSaved(t *testing.T) {
	b := openBase(t)
	if _, err := b.Sources.ExecContext(t.Context(), `INSERT INTO product(part, vendor, name, cves, key) VALUES
		('f', 'home', 'pro'||char(8203)||'g', 9, 'prog'), ('f', 'home', 'prog', 1, 'prog')`); err != nil {
		t.Fatal(err)
	}
	if p, err := Recognize(t.Context(), b, []string{"Prog"}, []string{"home"}); err != nil || p != "f:home:prog" {
		t.Errorf("%q %v", p, err)
	}
}
