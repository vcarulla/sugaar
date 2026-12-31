package report

import (
	"fmt"
	"strings"

	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
)

// winRegistry is what the Windows registry says about the system.
type winRegistry struct {
	Build, Edition, Kind, Show string // CurrentBuild, EditionID, InstallationType, DisplayVersion
	UBR                        uint64
	Reboot                     bool
}

var servers = map[string]string{"14393": "2016", "17763": "2019", "20348": "2022", "25398": "23h2-ac", "26100": "2025"}

func (i *Report) windows(r winRegistry) {
	if len(r.Build) != 5 || !number.MatchString(r.Build) {
		i.notify(msg.T("This version of Windows is too old or is not recognized"))
		return
	}
	version := "10.0." + r.Build
	full := fmt.Sprintf("%s.%d", version, r.UBR)
	l := &model.Place{Distro: "windows", Version: version, Packages: map[string]string{"windows": full}, Loose: map[string]model.Loose{},
		Added: []string{}, Kernels: []string{}, Reboot: r.Reboot}
	if r.Kind == "Client" {
		// ProductName says "Windows 10" on Windows 11 too: the build number decides.
		n := "10"
		if r.Build >= "22000" {
			n = "11"
		}
		l.Name = strings.TrimSpace("Windows " + n + " " + r.Edition + " " + r.Show)
		if r.Show != "" {
			l.Cycle = n + "-" + strings.ToLower(r.Show)
			business := strings.HasPrefix(r.Edition, "Enterprise") || strings.HasPrefix(r.Edition, "Education")
			switch {
			case strings.HasPrefix(r.Edition, "EnterpriseS"), strings.HasPrefix(r.Edition, "IoTEnterpriseS"):
				l.Cycle = "" // LTSC: it has its own dates
			case n == "11" && business:
				l.Cycle += "-e"
			case n == "11":
				l.Cycle += "-w"
			}
		}
	} else {
		l.Distro = "windows-server"
		l.Packages = map[string]string{"windows-server": full}
		l.Cycle = servers[r.Build]
		l.Name = strings.TrimSpace("Windows Server " + l.Cycle + " " + strings.TrimPrefix(r.Edition, "Server"))
	}
	i.Place = l
	i.Products = append(i.Products, Product{Origin: ScopeSystem, Name: l.Distro, Version: full, Active: true})
	i.Scopes = append(i.Scopes, ScopeSystem)
}
