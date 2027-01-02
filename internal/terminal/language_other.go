//go:build !windows

package terminal

func systemLanguage() string { return "" } // the environment already said it
