// Package sugaar carries the licenses, which have to travel with the program.
package sugaar

import _ "embed"

//go:embed LICENSE
var License string

// Brand says what can be done with the name and the images.
//
//go:embed BRAND.md
var Brand string

// ThirdParty are those of the libraries it includes.
//
//go:embed THIRD_PARTY.md
var ThirdParty string
