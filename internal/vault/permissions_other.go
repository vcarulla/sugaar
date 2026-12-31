//go:build !unix

package vault

// onlyForOwner does nothing: on Windows the data goes in LocalAppData, already private to each user.
func onlyForOwner() {}
