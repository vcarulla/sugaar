// Package sugaar carries the licenses, which have to travel with the program.
package sugaar

import _ "embed"

//go:embed LICENSE
var License string

// ThirdParty are those of the libraries it includes.
//
//go:embed THIRD_PARTY.md
var ThirdParty string
