package vault

import "testing"

func TestURI(t *testing.T) {
	for path, wanted := range map[string]string{
		"/home/ana/a b?#%.db": "file:///home/ana/a%20b%3F%23%25.db",
		"C:/Users/Ana/ñ x.db": "file:C:/Users/Ana/%C3%B1%20x.db",
		"//server/share/x.db": "file:////server/share/x.db",
	} {
		if x := uri(path); x != wanted {
			t.Error(path, x)
		}
	}
}
