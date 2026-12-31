package report

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/msg"
	ver "github.com/vcarulla/sugaar/internal/version"
)

// installed is an entry in the list of installed applications of Windows.
type installed struct {
	Key, Name, Version, Publisher, URL string
	User                               string // whose it is, if it is only for one account
}

var (
	// What is said of the edition and not of the program: "(x64 en-US)", "(64-bit)", "(User)".
	edition = regexp.MustCompile(`(?i)\s*\((?:[^()]*\b(?:x64|x86|amd64|arm64|64[- ]?bits?|32[- ]?bits?|64 bits)\b[^()]*|user|[a-z]{2}-[a-z]{2})\)`)
	chip    = regexp.MustCompile(`(?i)\s+(?:-\s+)?(?:x64|x86|amd64|arm64|win64|win32|64-bit|32-bit)\b`)
	inName  = regexp.MustCompile(`(?i)(?:^|\s)(?:version\s+|release\s+|v)?(\d+(?:\.\d+)+)[^\s()]*`)
	ending  = regexp.MustCompile(`(?i)(?:\s+(?:-|version|release))+$`)
	notSlug = regexp.MustCompile(`[^a-z0-9+#]+`)
	update  = regexp.MustCompile(`(?:^|[^A-Za-z])KB\d{6,}`)
	word    = regexp.MustCompile(`[\p{L}\p{N}][\p{L}\p{N}.+-]*`)
)

// company words do not tell whose program it is.
var company = []string{"inc", "inc.", "llc", "ltd", "ltd.", "gmbh", "corp", "corp.", "corporation", "co", "co.", "company", "limited", "s.a", "s.a.", "ag", "bv", "b.v.",
	"the", "and", "of", "project", "foundation", "software", "team", "community", "development", "developers", "technologies", "technology", "systems",
	"group", "international", "labs", "support", "help", "download", "store", "home", "code", "de", "es", "en", "us"}

// program tells the name apart from the version. The one in the name goes first: Python 3.12.1 says that its
// version is 3.12.1150.0.
func (x installed) program() (title, version string) {
	title = strings.Join(strings.Fields(x.Name), " ")
	title = edition.ReplaceAllString(title, "")
	if m := inName.FindStringSubmatch(title); m != nil {
		version = m[1]
		title = inName.ReplaceAllString(title, " ")
	}
	title = strings.Join(strings.Fields(chip.ReplaceAllString(title, "")), " ")
	title = ending.ReplaceAllString(title, "")
	if version == "" {
		version = cleanVersion(x.Version)
	}
	return title, version
}

// hints gathers who may have made it: each word of the publisher, all of them together, and its site.
func (x installed) hints() []string {
	publisher, _, _ := strings.Cut(x.Publisher, "<") // some add an address
	var words []string
	for _, w := range word.FindAllString(strings.ToLower(publisher), -1) {
		if !slices.Contains(company, w) {
			words = append(words, w)
		}
	}
	if len(words) > 1 {
		words = append([]string{strings.Join(words, "_")}, words...)
	}
	for _, w := range hintsFromURL(strings.ToLower(x.URL)) {
		if !slices.Contains(company, w) {
			words = append(words, w)
		}
	}
	return hintsOf(words)
}

// onlyUser ends the origin of what was installed for one account.
const onlyUser = "#user"

// ownProgram is whoever runs this. The programs of others carry a mark of whose they are.
const ownProgram = "me"

// mark ends the origin of a program of one account. With one for each account, what someone writes in their list
// never mixes with what others have. It does not tell who the account is.
func mark(account string) string {
	if account == ownProgram {
		return onlyUser
	}
	h := sha256.Sum256([]byte(account))
	return "#" + hex.EncodeToString(h[:4]) + onlyUser
}

// installedPrograms adds the ones that can be assessed. Each person writes their own list, so each one has a limit:
// whoever fills theirs does not push out the others. complete and accounts say which lists were read whole.
func (i *Report) installedPrograms(xs []installed, complete, accounts bool) {
	seen, count, over, nameless := map[string]int{}, map[string]int{}, map[string]bool{}, 0
	for _, x := range xs {
		title, v := x.program()
		if strings.TrimSpace(x.Name) == "" || update.MatchString(x.Key+" "+x.Name) || strings.HasPrefix(x.Key, "Steam App ") {
			continue // leftovers, patches of others, and games, that do not tell their version
		}
		slug := strings.Trim(notSlug.ReplaceAllString(strings.ToLower(title), "-"), "-")
		o := ScopeWindows + "/" + slug
		if x.User != "" {
			o += mark(x.User) // the same program may also be installed for everyone
		}
		if v == "" || !version.MatchString(v) || !origin.MatchString(o) || !short(title, 200) {
			nameless++
			continue
		}
		p := Product{Origin: o, Title: title, Version: v, Active: true, Hints: x.hints()}
		if n, has := seen[o]; has { // two versions, or 32 and 64 bits: the oldest counts
			if ver.Compare(v, i.Products[n].Version, false) < 0 {
				i.Products[n] = p
			}
			continue
		}
		limit := maxApps
		if x.User != "" {
			limit = maxOwn
		}
		if count[x.User] == limit || len(seen) == maxListed {
			over[x.User] = true
			continue
		}
		count[x.User]++
		seen[o] = len(i.Products)
		i.Products = append(i.Products, p)
	}
	if over[""] {
		i.notify(msg.T("There are more than {max} applications: the rest were not read", "max", maxApps))
		complete = false
		delete(over, "")
	}
	if len(over) > 0 {
		i.notify(msg.T("{n} account has too many programs of its own: some were not read|{n} accounts have too many programs of their own: some were not read", "n", len(over)))
		accounts = false
	}
	if nameless > 0 {
		i.notify(msg.T("{n} application does not tell its name or version|{n} applications do not tell their name or version", "n", nameless))
	}
	if complete {
		i.Scopes = append(i.Scopes, ScopeWindows)
	}
	if accounts {
		i.Scopes = append(i.Scopes, ScopeAccounts)
	}
}
