package setup

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
)

const infoText = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>sugaar</string>
<key>CFBundleName</key><string>Sugaar</string>
<key>CFBundleDisplayName</key><string>Sugaar</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleExecutable</key><string>sugaar</string>
<key>CFBundleIconFile</key><string>sugaar</string>
<key>CFBundleShortVersionString</key><string>%[1]s</string>
<key>CFBundleVersion</key><string>%[1]s</string>
<key>LSMinimumSystemVersion</key><string>12.0</string>
<key>LSUIElement</key><true/>
</dict></plist>
`

// Bundle writes Sugaar.app around a program for macOS. It can be done from any system.
func Bundle(app, program, version string) error {
	inside := filepath.Join(app, "Contents")
	if err := write(filepath.Join(inside, "Info.plist"), fmt.Appendf(nil, infoText, escape(version))); err != nil {
		return err
	}
	if err := write(filepath.Join(inside, "Resources", "sugaar.icns"), icns(iconPNG)); err != nil {
		return err
	}
	return copyProgram(program, filepath.Join(inside, "MacOS", "sugaar"))
}

// icns wraps a 512-point PNG in the format of the icons of macOS.
func icns(png []byte) []byte {
	b := bytes.NewBufferString("icns")
	size := func(n int) { _ = binary.Write(b, binary.BigEndian, uint32(n)) } // writing to memory does not fail
	size(len(png) + 16)
	b.WriteString("ic09")
	size(len(png) + 8)
	b.Write(png)
	return b.Bytes()
}

func escape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

const loginText = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>` + loginName + `</string>
<key>ProgramArguments</key><array>%s</array>
<key>RunAtLoad</key><true/>
<key>AbandonProcessGroup</key><true/>
</dict></plist>
`

const loginName = "sugaar.login"

func loginItem(program string, args ...string) []byte {
	list := ""
	for _, x := range append([]string{program}, args...) {
		list += "<string>" + escape(x) + "</string>"
	}
	return fmt.Appendf(nil, loginText, list)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
