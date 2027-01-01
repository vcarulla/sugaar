package vault

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// letIn gives everyone permission to read, without touching the rest.
func letIn(t *testing.T, path, flags string) {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;" + flags + ";FA;;;" + u.User.Sid.String() + ")(A;" + flags + ";FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	list, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, list, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateInsideAnOpenFolder(t *testing.T) {
	dir := t.TempDir()
	letIn(t, dir, "OICI")

	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ownerOnly(plain) == nil {
		t.Fatal("the folder was not open to everyone: the rest proves nothing")
	}

	keys := NewKeyring(dir, filepath.Join(dir, "key"))
	if err := keys.Save(newKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Read(); err != nil {
		t.Error("a key just created should be private:", err)
	}
	letIn(t, keys.File, "")
	if _, err := keys.Read(); err == nil {
		t.Error("accepted a key that others can read")
	}

	data := filepath.Join(dir, "new", "data")
	if err := createFolder(data); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(data, "sugaar.db")
	if err := os.WriteFile(inside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ownerOnly(inside); err != nil {
		t.Error("what is created in the data folder should be private:", err)
	}
	if err := createFolder(data); err != nil {
		t.Error("an existing folder is fine:", err)
	}
}
