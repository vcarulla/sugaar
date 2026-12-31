package agent

// Options of the installation: what the agent does not read unless it is asked to.
type Options struct {
	Docker   bool // on Linux, the containers
	Accounts bool // on Windows, what each person installed only for them
}
