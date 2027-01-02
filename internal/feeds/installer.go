package feeds

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/msg"
)

const (
	releaseAddress   = "https://api.github.com/repos/vcarulla/sugaar/releases/tags/v"
	installerAddress = "https://github.com/vcarulla/sugaar/releases/download/v"
	maxInstaller     = 100 << 20
)

// GitHub keeps the files of the releases in its own storage, so here it may send us there, and nowhere else.
var installerClient = &http.Client{Timeout: 15 * time.Minute, CheckRedirect: func(r *http.Request, previous []*http.Request) error {
	h := r.URL.Hostname()
	if len(previous) > 5 || r.URL.Scheme != "https" || h != "github.com" && !strings.HasSuffix(h, ".githubusercontent.com") {
		return errRedirect
	}
	return nil
}}

// Installer downloads a file of a published version, and only returns it if it is the one GitHub has on record.
func Installer(ctx context.Context, version, name string) ([]byte, error) {
	b, _, err := try(context.WithValue(ctx, capKey{}, int64(4<<20)), releaseAddress+version)
	if err != nil {
		return nil, err
	}
	sum, err := digestOf(b, version, name)
	if err != nil {
		return nil, err
	}
	file, _, err := tryWith(context.WithValue(ctx, capKey{}, int64(maxInstaller)), installerClient, installerAddress+version+"/"+name)
	if err != nil {
		return nil, err
	}
	if got := sha256.Sum256(file); hex.EncodeToString(got[:]) != sum {
		return nil, msg.E("The file that arrived is not the published one. Nothing was installed.")
	}
	return file, nil
}

// digestOf reads the fingerprint of a file in the answer of GitHub.
func digestOf(b []byte, version, name string) (string, error) {
	var x struct {
		Tag    string `json:"tag_name"`
		Draft  bool
		Assets []struct{ Name, Digest string }
	}
	if err := json.Unmarshal(b, &x); err != nil {
		return "", err
	}
	for _, a := range x.Assets {
		sum, has := strings.CutPrefix(a.Digest, "sha256:")
		if raw, err := hex.DecodeString(sum); a.Name == name && has && err == nil && len(raw) == sha256.Size && x.Tag == "v"+version && !x.Draft {
			return strings.ToLower(sum), nil
		}
	}
	return "", msg.E("That version has no installer for this system.")
}
