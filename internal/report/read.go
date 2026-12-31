package report

import (
	"context"
	"runtime"

	"github.com/vcarulla/sugaar/internal/msg"
)

// Read builds the report of this host. It changes nothing.
func Read(ctx context.Context, program string) (*Report, error) { return read(ctx, program, false) }

// ReadAccounts includes, on Windows, what each person installed only for them. It takes permission to read it.
func ReadAccounts(ctx context.Context, program string) (*Report, error) {
	return read(ctx, program, true)
}

func read(ctx context.Context, program string, accounts bool) (*Report, error) {
	i := &Report{accounts: accounts, Schema: Schema, Agent: program, Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Products: []Product{}, Scopes: []string{}, Notices: []msg.M{}}
	if err := i.read(ctx); err != nil {
		return nil, err
	}
	i.tidy()
	return i, i.Validate()
}

// tidy empties what the server would not accept, so one odd label does not stop the whole report.
func (i *Report) tidy() {
	for n := range i.Products {
		p := &i.Products[n]
		if !version.MatchString(p.Version) {
			p.Version = ""
		}
		if !short(p.Title, 200) {
			p.Title = ""
		}
	}
}
