package terminal

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/vcarulla/sugaar/internal/i18n"
	"github.com/vcarulla/sugaar/internal/msg"
)

// language that was asked for. Empty until it is known: --lang wins over the rest.
var language string

// LanguageOption adds --lang.
func LanguageOption(fs *flag.FlagSet) { fs.StringVar(&language, "lang", "", langHelp) }

// Lookup finds the texts in the chosen language.
func Lookup() msg.Lookup { return i18n.In(Chosen()) }

// Say writes a message for whoever is at the terminal.
func Say(m msg.M) { SayTo(os.Stdout, m) }

func SayTo(w io.Writer, m msg.M) { fmt.Fprintln(w, m.In(Lookup())) }

const langHelp = "language of the messages, such as en or es (default: the one of the system)"

// Command of a program, and what it does.
type Command struct {
	Name string // what is typed
	What msg.M
}

// Help is what a program says about itself.
type Help struct {
	Intro    []msg.M
	Usage    msg.M
	Commands []Command
}

// Print writes it, with the options at the end.
func (h Help) Print(fs *flag.FlagSet) {
	w := fs.Output()
	for _, m := range h.Intro {
		SayTo(w, m)
	}
	fmt.Fprintln(w)
	SayTo(w, h.Usage)
	fmt.Fprintln(w)
	look := Lookup()
	for _, c := range h.Commands {
		if c.Name == "" {
			c.Name = msg.T("(no command)").In(look)
		}
		fmt.Fprintf(w, "  %-20s %s\n", c.Name, c.What.In(look))
	}
	fmt.Fprintln(w)
	SayTo(w, msg.T("Options:"))
	fs.PrintDefaults()
}

// AskSecret reads it without showing it, or from the input if there is no terminal.
func AskSecret(prompt msg.M) (string, error) {
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		fmt.Print(prompt.In(Lookup()), " ")
		b, err := term.ReadPassword(fd)
		fmt.Println()
		return strings.TrimSpace(string(b)), err
	}
	l, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && l == "" {
		return "", err
	}
	return strings.TrimSpace(l), nil
}
