// Command sugaar-agent reports the versions of this host to Sugaar, and nothing else. It is the part of Sugaar that the
// other hosts need: without its page, its lists or its database.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/vcarulla/sugaar"
	"github.com/vcarulla/sugaar/internal/agentcli"
	"github.com/vcarulla/sugaar/internal/terminal"
	ver "github.com/vcarulla/sugaar/internal/version"
)

var version = "dev" // set by the build

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "ERROR:", terminal.InLanguage(err, terminal.Lookup()))
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	// The service runs «agent run», which the whole Sugaar understands too.
	if len(args) > 0 && args[0] == "agent" {
		args = args[1:]
	}
	if len(args) == 1 {
		switch args[0] {
		case "version":
			fmt.Println("sugaar-agent", version, runtime.GOOS+"/"+runtime.GOARCH, ver.Revision())
			return nil
		case "licenses":
			fmt.Print(sugaar.License, "\n", sugaar.Brand, "\n", sugaar.ThirdParty)
			return nil
		}
	}
	return agentcli.Run(ctx, "sugaar-agent", version, args)
}
