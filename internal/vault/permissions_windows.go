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

// CreateFolder creates the data folder, if it is missing, only for this user. An existing one keeps its
// permissions: they are its owner's choice.
func CreateFolder(path string) error {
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

// CreatePrivate creates a file that only this user can open. It must not exist. It sets the
// permissions while creating the file: there is no moment in which others can open it.
func CreatePrivate(path string) (*os.File, error) {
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

// ownerOnly rejects a file that belongs to someone else, or that gives others any permission.
func ownerOnly(path string) error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	trusted := func(who *windows.SID) bool {
		return who != nil && (who.Equals(u.User.Sid) || who.IsWellKnown(windows.WinLocalSystemSid) ||
			who.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	}
	open := msg.E("Other users can open {path}. In its Properties > Security, leave only your user.", "path", path)
	if owner, _, err := sd.Owner(); err != nil || !trusted(owner) { // the owner can always change the permissions
		return open
	}
	list, _, err := sd.DACL()
	if err != nil || list == nil { // without a list, everyone gets in
		return open
	}
	for i := range uint32(list.AceCount) {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &a); err != nil {
			return err
		}
		if a.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || a.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if a.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !trusted((*windows.SID)(unsafe.Pointer(&a.SidStart))) {
			return open
		}
	}
	return nil
}
