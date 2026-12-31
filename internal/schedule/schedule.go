// Package schedule tells when something that repeats is due.
package schedule

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/msg"
)

// Modes of a schedule.
const (
	Auto   = "auto"   // as often as each task needs
	Hours  = "hours"  // every so many hours
	Week   = "week"   // on some days of the week
	Days   = "days"   // every so many days
	Manual = "manual" // only when a person asks
)

const (
	maxHours = 24
	maxDays  = 30
	maxTimes = 6
)

// S is a schedule. Its times are those of the clock of this computer.
type S struct {
	Mode  string    `json:"mode"`
	Every int       `json:"every"` // hours or days
	Week  []int     `json:"week"`  // 0 is Sunday
	Times []string  `json:"times"` // "15:04", sorted
	Since time.Time `json:"since"` // when it was chosen: what was due before does not count
}

// Check validates what a person chose and leaves out what its mode does not use.
func (s *S) Check(now time.Time) error {
	clean := S{Mode: s.Mode, Week: []int{}, Times: []string{}, Since: now.Truncate(time.Second)}
	switch s.Mode {
	case Auto, Manual:
	case Hours:
		if clean.Every = s.Every; s.Every < 1 || s.Every > maxHours {
			return msg.E("The hours must be between 1 and {max}.", "max", maxHours)
		}
	case Week:
		clean.Week = slices.Compact(slices.Sorted(slices.Values(s.Week)))
		if len(clean.Week) == 0 {
			return msg.E("Choose at least one day.")
		}
		if clean.Week[0] < 0 || clean.Week[len(clean.Week)-1] > 6 {
			return msg.E("The request is not valid.")
		}
	case Days:
		if clean.Every = s.Every; s.Every < 1 || s.Every > maxDays {
			return msg.E("The days must be between 1 and {max}.", "max", maxDays)
		}
	default:
		return msg.E("The request is not valid.")
	}
	if s.Mode == Week || s.Mode == Days {
		clean.Times = slices.Compact(slices.Sorted(slices.Values(s.Times)))
		if len(clean.Times) == 0 {
			return msg.E("Choose at least one time.")
		}
		if len(clean.Times) > maxTimes {
			return msg.E("There can be at most {max} times.", "max", maxTimes)
		}
		for _, x := range clean.Times {
			if _, err := time.Parse("15:04", x); err != nil || len(x) != 5 {
				return msg.E("The time does not exist or is not written as hours:minutes.")
			}
		}
	}
	*s = clean
	return nil
}

// Same tells whether both ask for the same, whenever they were chosen.
func (s S) Same(o S) bool {
	return s.Mode == o.Mode && s.Every == o.Every && slices.Equal(s.Week, o.Week) && slices.Equal(s.Times, o.Times)
}

// Due tells whether it has to be done now, having done it last at `last`. What was missed while the
// program was closed is done once. Auto is up to each task.
func (s S) Due(last, now time.Time) bool {
	switch s.Mode {
	case Hours:
		// A last time in the future is a clock that was wrong: it must not wait for it.
		return last.After(now) || now.Sub(last) >= time.Duration(s.Every)*time.Hour
	case Week, Days:
		at := s.search(now, -1)
		return !at.IsZero() && (last.Before(at) || last.After(now))
	}
	return false
}

// Next is when it will be due, or zero if that is not known.
func (s S) Next(last, now time.Time) time.Time {
	switch {
	case s.Mode == Auto || s.Mode == Manual:
		return time.Time{}
	case s.Due(last, now):
		return now
	case s.Mode == Hours:
		return last.Add(time.Duration(s.Every) * time.Hour)
	}
	return s.search(now, 1)
}

// search the closest moment before (step -1, now included) or after now (step 1).
func (s S) search(now time.Time, step int) time.Time {
	times := slices.Clone(s.Times)
	slices.SortFunc(times, func(a, b string) int { return step * cmp.Compare(a, b) })
	since := s.Since.In(now.Location())
	y, m, d := now.Date()
	for i := range maxDays + 2 {
		day := time.Date(y, m, d+step*i, 12, 0, 0, 0, now.Location()) // at noon no clock change moves the day
		if s.Mode == Week && !slices.Contains(s.Week, int(day.Weekday())) || s.Mode == Days && days(since, day)%s.Every != 0 {
			continue
		}
		for _, x := range times {
			c, _ := time.Parse("15:04", x)
			at := time.Date(y, m, d+step*i, c.Hour(), c.Minute(), 0, 0, now.Location())
			if step > 0 && at.After(now) || step < 0 && !at.After(now) && at.After(since) {
				return at
			}
		}
	}
	return time.Time{}
}

// days between two dates, without counting hours.
func days(a, b time.Time) int {
	n := func(t time.Time) int64 {
		y, m, d := t.Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix() / 86400
	}
	return int(n(b) - n(a))
}

var weekdays = []msg.M{msg.T("Sunday"), msg.T("Monday"), msg.T("Tuesday"), msg.T("Wednesday"), msg.T("Thursday"), msg.T("Friday"), msg.T("Saturday")}

// Describe it in words, for the log.
func (s S) Describe() msg.M {
	times := strings.Join(s.Times, ", ")
	switch s.Mode {
	case Auto:
		return msg.T("automatic")
	case Hours:
		return msg.T("every hour|every {n} hours", "n", s.Every)
	case Week:
		ds := []msg.M{}
		for _, d := range s.Week {
			ds = append(ds, weekdays[d])
		}
		return msg.T("{days} at {times}", "days", ds, "times", times)
	case Days:
		return msg.T("every day at {times}|every {n} days at {times}", "n", s.Every, "times", times)
	}
	return msg.T("only by hand")
}
