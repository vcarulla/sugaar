//go:build !windows

package main

func systemLanguage() string { return "" } // the environment already said it
