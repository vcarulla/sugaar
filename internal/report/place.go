package report

import "github.com/vcarulla/sugaar/internal/msg"

type Kernel struct {
	Runs    string `json:"runs"`
	Source  string `json:"source"`
	Version string `json:"version"`
}

type Loose struct {
	Version  string   `json:"version"`
	Binaries []string `json:"binaries"`
}

// Place is a system with packages: a host or a Proxmox container.
type Place struct {
	Distro   string            `json:"distro"`
	Version  string            `json:"version"`
	Origin   string            `json:"origin"`
	Seen     string            `json:"seen"`
	Packages map[string]string `json:"packages"`
	Loose    map[string]Loose  `json:"loose"`
	Added    []string          `json:"added"`
	Kernel   *Kernel           `json:"kernel"`
	Kernels  []string          `json:"kernels"`
	Reboot   bool              `json:"reboot"`
	Reason   msg.M             `json:"reason"` // why it needs a reboot
	Auto     bool              `json:"auto"`
	Lists    int64             `json:"lists"`
	Name     string            `json:"name"`  // "Windows 11 Pro 24H2"
	Cycle    string            `json:"cycle"` // name in endoflife.date, if the version does not give it
}
