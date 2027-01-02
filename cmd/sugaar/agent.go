package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"

	"github.com/vcarulla/sugaar/internal/agent"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
)

func agentHelp() help {
	return help{
		intro: []msg.M{msg.T("The agent reports the versions of this host. It can only be asked to do it now.")},
		usage: msg.T("Usage: {command}", "command", "sugaar agent <command> [options]"),
		commands: []command{
			{"show", msg.T("shows what it would report, without sending anything")},
			{"install", msg.T("connects it with a code from Sugaar and leaves it running")},
			{"send", msg.T("reports now")},
			{"uninstall", msg.T("removes it")},
			{"join", msg.T("only connects it, without installing the service")},
			{"run", msg.T("reports as often as Sugaar says (used by the service)")},
		},
	}
}

func runAgent(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	docker := fs.Bool("docker", false, "when installing on Linux, also read the containers. It gives access to the docker group, which amounts to administrator")
	accounts := fs.Bool("user-programs", false, "when installing on Windows, also read the programs that each person installed only for them. The service may read those lists, and nothing else of theirs")
	folder := fs.String("state", agent.Folder(), "folder with the agent's identity")
	fs.StringVar(&language, "lang", "", langHelp)
	fs.Usage = func() { agentHelp().print(fs) }
	if len(args) == 0 {
		fs.Usage()
		return msg.E("The command is missing")
	}
	options := args[1:]
	if strings.HasPrefix(args[0], "-") { // sugaar agent --help
		options = args
	}
	if err := fs.Parse(options); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if fs.NArg() > 0 {
		// Other users of the host would see a code in the arguments.
		return msg.E("It takes no more arguments: the code is pasted when the program asks for it")
	}
	switch args[0] {
	case "show":
		read := report.Read
		if *accounts {
			read = report.ReadAccounts
		}
		i, err := read(ctx, version)
		if err != nil {
			return err
		}
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		return e.Encode(i)
	case "install", "join":
		code, err := askSecret(msg.T("Paste the code from Sugaar (it is not shown when you paste it):"))
		if err != nil {
			return err
		}
		if args[0] == "join" {
			if err := agent.Prepare(*folder); err != nil {
				return err
			}
			err = agent.Join(ctx, *folder, code)
		} else {
			err = agent.Install(ctx, code, agent.Options{Docker: *docker, Accounts: *accounts})
		}
		if err == nil {
			say(msg.T("Done: this host is now connected."))
		}
		return err
	case "send":
		i, notice, err := agent.Send(ctx, *folder, version, *accounts)
		if err != nil {
			return err
		}
		say(agent.Sent(i))
		for _, m := range i.Notices {
			say(msg.T("Notice: {text}", "text", m))
		}
		if notice != nil {
			say(msg.T("Notice: {text}", "text", notice))
		}
		return nil
	case "run":
		if was, err := agent.AsService(version, *accounts); was || err != nil {
			return err
		}
		return agent.Run(ctx, *folder, version, *accounts, say)
	case "uninstall":
		if err := agent.Uninstall(); err != nil {
			return err
		}
		say(msg.T("Done. You still have to remove the host in Sugaar."))
		return nil
	}
	fs.Usage()
	return msg.E("Unknown command: {command}", "command", "agent "+args[0])
}
