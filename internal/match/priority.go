package match

import (
	"math"
	"strings"

	"github.com/vcarulla/sugaar/internal/msg"
)

// The base is the table in CISA's directive BOD 26-04 (June 2026): exposure, confirmed exploitation,
// whether the attack can be automated and how much control it gives. EPSS, which that table does not
// use, is added because it better separates what later gets exploited. docs/PRIORITIES.md explains
// each difference and how it was measured.
const (
	EPSSHigh   = 0.10
	EPSSMedium = 0.01
)

// Deadlines are the suggested times to fix each priority.
var Deadlines = map[int]msg.M{
	1: days(3), 2: days(14), 3: days(30), 4: days(60), 5: msg.T("next update"),
}

func days(n int) msg.M { return msg.T("{n} day|{n} days", "n", n) }

// attack tells whether it can be automated and whether it gives total control. CISA's analysis (SSVC)
// comes first; without it, both are deduced from the CVSS vector. With neither, the same as CISA is
// assumed: no and yes.
func attack(automatable, impact, vector string) (automatic, control bool, per string) {
	if automatable != "" && impact != "" {
		return automatable == "yes", impact == "total", "CISA"
	}
	v := map[string]string{}
	for p := range strings.SplitSeq(vector, "/") {
		k, x, _ := strings.Cut(p, ":")
		v[k] = x
	}
	high := func(ks ...string) bool {
		for _, k := range ks {
			if v[k] == "H" || v[k] == "C" { // C is "complete" in CVSS 2
				return true
			}
		}
		return false
	}
	if v["AV"] == "" {
		return false, true, ""
	}
	unprivileged := v["PR"] == "N" && v["UI"] == "N" || v["Au"] == "N"
	return v["AV"] == "N" && v["AC"] == "L" && unprivileged && v["AT"] != "P",
		high("C", "VC") && high("I", "VI"), "CVSS"
}

func (h *Finding) exploited() bool {
	return h.KEV != "" || h.ExploitedPer != "" || h.Exploitation == "active"
}

// level is the priority before looking at the host's importance. Unknown exposure is treated as
// internet: better to review too much.
func (h Finding) level() int {
	exposed, both, either := h.Exposure != "internal", h.Automatic && h.Control, h.Automatic || h.Control
	switch {
	case h.exploited():
		if both || exposed && either {
			return 1
		}
		return 2
	case exposed && both && h.EPSS >= EPSSHigh:
		return 1
	case exposed && (both || h.EPSS >= EPSSHigh):
		return 2
	case h.EPSS >= EPSSHigh, exposed && either && h.EPSS >= EPSSMedium:
		return 3
	case exposed && either, h.Automatic, h.Control && h.EPSS >= EPSSMedium:
		return 4
	}
	return 5
}

func (h *Finding) reason() []msg.M {
	var xs []msg.M
	switch {
	case h.KEV != "":
		xs = append(xs, msg.T("confirmed exploitation (KEV)"))
	case h.ExploitedPer != "":
		xs = append(xs, msg.T("exploitation reported by {source}", "source", h.ExploitedPer))
	case h.Exploitation == "active":
		xs = append(xs, msg.T("confirmed exploitation (CISA)"))
	}
	xs = append(xs, msg.T("EPSS {percent}%", "percent", math.Round(h.EPSS*1000)/10))
	if h.Automatic {
		xs = append(xs, msg.T("the attack can be automated"))
	}
	switch {
	case h.AttackFrom == "" && h.Control:
		xs = append(xs, msg.T("impact not analyzed"))
	case h.Control:
		xs = append(xs, msg.T("gives total control"))
	default:
		xs = append(xs, msg.T("partial impact"))
	}
	switch h.Exposure {
	case "unknown":
		return append(xs, msg.T("exposure not confirmed"))
	case "internet":
		return append(xs, msg.T("exposed to the internet"))
	}
	return append(xs, msg.T("internal exposure"))
}

func (h *Finding) prioritize(importance string) {
	xs := h.reason()
	h.Priority = h.level()
	// The same cases in which CISA asks to look for traces of an intrusion, besides fixing.
	h.Review = h.exploited() && h.Control && (h.Automatic || h.Exposure != "internal")
	if importance == "high" && h.Priority >= 2 && h.Priority <= 4 {
		h.Priority--
		xs = append(xs, msg.T("high-importance host"))
	} else if importance == "low" && h.Priority <= 4 && !h.exploited() {
		h.Priority++
		xs = append(xs, msg.T("low-importance host"))
	}
	h.Reason = msg.Join(", ", xs...)
}
