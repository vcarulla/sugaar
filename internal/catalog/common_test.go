package catalog

import "testing"

func TestCommon(t *testing.T) {
	for k, p := range commonNames {
		if k != Key(k) || !Valid(p) {
			t.Error(k, p)
		}
	}
	if Common("Apache") != "a:apache:http_server" || Common("VMware ESXi") != "o:vmware:esxi" || Common("Printer") != "" {
		t.Error("common names")
	}
}
