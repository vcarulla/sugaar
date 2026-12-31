package vault

import (
	"testing"

	"github.com/zalando/go-keyring"
)

func TestExactDecisions(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	b, err := Open(t.Context(), dir, NewKeyring(dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.ExecContext(t.Context(), `
INSERT INTO inventory(product, version, component, environment, exposure, seen, note, origin)
  SELECT 'redis', '1', column1, '', 'internal', '', '', '' FROM (VALUES('web'), ('Web2'), ('db'));
INSERT INTO place VALUES('host web', '{}');
INSERT INTO decision(cve, component, state, reason, date, expires)
  SELECT column1, column2, 'not_applicable', 'x', '', '' FROM (VALUES('A', 'web'), ('B', 'we'), ('C', '*'), ('D', 'gone host'), ('A', 'web2'));`+ExactDecisions); err != nil {
		t.Fatal(err)
	}
	var s string
	if err := b.QueryRowContext(t.Context(), "SELECT group_concat(cve||':'||component, ' ' ORDER BY cve, lower(component)) FROM decision").Scan(&s); err != nil {
		t.Fatal(err)
	}
	if s != "A:host web A:web A:web2 B:host web B:web B:Web2 C:* D:gone host" {
		t.Error(s)
	}
}
