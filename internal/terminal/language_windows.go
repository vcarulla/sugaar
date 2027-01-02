package terminal

import "golang.org/x/sys/windows"

func systemLanguage() string {
	ls, err := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	if err != nil || len(ls) == 0 {
		return ""
	}
	return ls[0]
}
