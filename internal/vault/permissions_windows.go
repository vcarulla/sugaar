package vault

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vcarulla/sugaar/internal/msg"
)

// private lets in this user, the system and the administrators, and inherits nothing from the folder above.
// With flags "OICI", what is created inside gets the same.
func private(flags string) (*windows.SecurityAttributes, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sddl := "D:P"
	for _, who := range []string{"SY", "BA", u.User.Sid.String()} {
		sddl += "(A;" + flags + ";FA;;;" + who + ")"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

// createFolder leaves the permissions of an existing folder as they are: they are its owner's choice.
func createFolder(path string) error {
	if i, err := os.Stat(path); err == nil && i.IsDir() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	sa, err := private("OICI")
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, sa); err != nil && !errors.Is(err, fs.ErrExist) {
		return &fs.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// createPrivate sets the permissions while creating the file: there is no moment in which others can open it.
func createPrivate(path string) (*os.File, error) {
	sa, err := private("")
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, windows.FILE_SHARE_READ, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// ownerOnly rejects a file that someone else could read, or whose permissions they could change.
func ownerOnly(path string) error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	open := msg.E("Other users can read {path}. In its Properties > Security, leave only your user.", "path", path)
	list, _, err := sd.DACL()
	if err != nil || list == nil { // without a list, everyone gets in
		return open
	}
	const reads = windows.FILE_READ_DATA | windows.GENERIC_READ | windows.GENERIC_ALL | windows.WRITE_DAC | windows.WRITE_OWNER
	for i := range uint32(list.AceCount) {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &a); err != nil {
			return err
		}
		if a.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || a.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || a.Mask&reads == 0 {
			continue
		}
		who := (*windows.SID)(unsafe.Pointer(&a.SidStart))
		if a.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !who.Equals(u.User.Sid) &&
			!who.IsWellKnown(windows.WinLocalSystemSid) && !who.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return open
		}
	}
	return nil
}
