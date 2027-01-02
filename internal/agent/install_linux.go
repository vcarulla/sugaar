package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/vcarulla/sugaar/internal/msg"
	copies "github.com/vcarulla/sugaar/internal/program"
)

const (
	installedProgram = "/usr/local/bin/sugaar-agent"
	service          = "sugaar-agent"
	unit             = "/etc/systemd/system/" + service + ".service"
	stateFolder      = "/var/lib/" + service
)

// Folder of the state. systemd tells it and keeps it for the agent alone.
func Folder() string {
	if d := os.Getenv("STATE_DIRECTORY"); d != "" {
		return d
	}
	return stateFolder
}

// A throwaway user, without privileges, that cannot write outside its folder.
const unitText = `[Unit]
Description=Sugaar agent: reports the installed versions
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/bin/sugaar-agent agent run
Restart=always
RestartSec=60
DynamicUser=yes
StateDirectory=sugaar-agent
StateDirectoryMode=0700
UMask=0077
%sNoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
MemoryMax=512M
Nice=10

[Install]
WantedBy=multi-user.target
`

func systemctl(x ...string) error {
	b, err := exec.Command("systemctl", x...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(x, " "), err, strings.TrimSpace(string(b)))
	}
	return nil
}

func Install(ctx context.Context, code string, o Options) error {
	if os.Geteuid() != 0 {
		return msg.E("Installing needs sudo")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return msg.E("This system does not use systemd: you can use «join» and schedule «send»")
	}
	if err := copies.Copy(copies.Here(), installedProgram, os.Rename); err != nil {
		return err
	}
	if err := os.MkdirAll(stateFolder, 0o700); err != nil {
		return err
	}
	if err := Join(ctx, stateFolder, code); err != nil {
		return err // if there was an agent already, it stays as it was
	}
	group := ""
	if o.Docker {
		group = "SupplementaryGroups=docker\n"
	}
	if err := os.WriteFile(unit, fmt.Appendf(nil, unitText, group), 0o644); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if err := systemctl("enable", service); err != nil {
		return err
	}
	return systemctl("restart", service)
}

// Uninstall removes the service and the identity. The program stays.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return msg.E("Uninstalling needs sudo")
	}
	err := systemctl("disable", "--now", service)
	if e := os.Remove(unit); e != nil && !errors.Is(e, os.ErrNotExist) {
		err = errors.Join(err, e)
	}
	return errors.Join(err, systemctl("daemon-reload"), os.RemoveAll(stateFolder), os.RemoveAll("/var/lib/private/"+service))
}

// AsService is not needed on Linux: systemd runs the normal command.
func AsService(string, bool) (bool, error) { return false, nil }
