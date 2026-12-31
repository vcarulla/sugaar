package feeds

import (
	"encoding/json"
	"testing"
)

func TestSystems(t *testing.T) {
	const program = `"Vulnerable":true,"Criteria":"cpe:2.3:a:home:prog:*:*:*:*:*:`
	node := func(cpes string) string { return `{"Nodes":[{"CpeMatch":[{` + program + cpes }
	for name, c := range map[string][2]string{
		"target":       {node(`windows:*:*"}]}]}`), "windows"},
		"all":          {node(`*:*:*"}]}]}`), ""},
		"addon":        {node(`node.js:*:*"}]}]}`), "addon"},
		"not a system": {node(`python:*:*"}]}]}`), ""},
		"running on": {`{"Operator":"AND","Nodes":[{"CpeMatch":[{` + program + `*:*:*"}]},{"CpeMatch":[
			{"Vulnerable":false,"Criteria":"cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"},{"Vulnerable":false,"Criteria":"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}]}]}`, "linux,macos"},
		"one unknown": {`{"Operator":"AND","Nodes":[{"CpeMatch":[{` + program + `*:*:*"}]},{"CpeMatch":[
			{"Vulnerable":false,"Criteria":"cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"},{"Vulnerable":false,"Criteria":"cpe:2.3:o:nobody:odd:-:*:*:*:*:*:*:*"}]}]}`, ""},
		"alternative": {`{"Operator":"OR","Nodes":[{"CpeMatch":[{` + program + `*:*:*"}]},{"CpeMatch":[
			{"Vulnerable":false,"Criteria":"cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"}]}]}`, ""},
	} {
		var i nvdItem
		if err := json.Unmarshal([]byte(`{"Configurations":[`+c[0]+`]}`), &i); err != nil {
			t.Fatal(name, err)
		}
		rs := i.cpeRules()[key{"a", "home", "prog"}]
		if len(rs) != 1 || rs[0].Systems != c[1] {
			t.Errorf("%s: %+v", name, rs)
		}
	}
	var i nvdItem
	if err := json.Unmarshal([]byte(`{"Affected":[{"AffectedData":[{"Vendor":"Home","Product":"Prog","Platforms":["Windows","MacOS"],"Versions":[{"Version":"1","Status":"affected"}]}]}]}`), &i); err != nil {
		t.Fatal(err)
	}
	if rs := i.vendorRules()[key{VendorPart, "home", "prog"}]; len(rs) != 1 || rs[0].Systems != "macos,windows" {
		t.Errorf("%+v", rs)
	}
	// Ranges stored by an earlier version have one field less.
	if rs, err := Ranges([]byte("\x00*\x1f*\x1f*\x1f1\x1f\x1f\x1f2"), "c", "p"); err != nil || !rs[0].En("macos") {
		t.Error(rs, err)
	}
}
