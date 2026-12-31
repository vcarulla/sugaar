package schedule

import (
	"testing"
	"time"
	_ "time/tzdata" // Windows does not have it
)

func at(t *testing.T, z *time.Location, s string) time.Time {
	t.Helper()
	x, err := time.ParseInLocation("2006-01-02 15:04", s, z)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestDue(t *testing.T) {
	z := time.FixedZone("x", -3*3600)
	// January 1, 2026 is a Thursday.
	week := S{Mode: Week, Week: []int{1, 4}, Times: []string{"10:00", "18:30"}, Since: at(t, z, "2026-01-01 12:00")}
	third := S{Mode: Days, Every: 3, Times: []string{"02:00"}, Since: at(t, z, "2026-01-01 12:00")}
	daily := S{Mode: Days, Every: 1, Times: []string{"09:00"}, Since: at(t, z, "2026-01-01 12:00")}
	six := S{Mode: Hours, Every: 6}
	for _, x := range []struct {
		s               S
		last, now, next string
		due             bool
	}{
		{week, "2025-12-20 00:00", "2026-01-01 12:01", "2026-01-01 18:30", false}, // 10:00 was before choosing it
		{week, "2025-12-20 00:00", "2026-01-01 18:29", "2026-01-01 18:30", false},
		{week, "2025-12-20 00:00", "2026-01-01 18:30", "2026-01-01 18:30", true},
		{week, "2026-01-01 18:30", "2026-01-02 10:00", "2026-01-05 10:00", false},
		{week, "2026-01-01 18:30", "2026-01-20 03:00", "2026-01-20 03:00", true}, // closed for weeks: once
		{week, "2026-01-20 03:00", "2026-01-20 03:01", "2026-01-22 10:00", false},
		{third, "2026-01-01 12:00", "2026-01-03 23:59", "2026-01-04 02:00", false},
		{third, "2026-01-01 12:00", "2026-01-04 02:00", "2026-01-04 02:00", true},
		{third, "2026-01-04 02:00", "2026-01-06 02:00", "2026-01-07 02:00", false},
		{daily, "2026-01-01 12:00", "2026-01-01 23:00", "2026-01-02 09:00", false},
		{daily, "2026-01-02 09:00", "2026-01-03 09:01", "2026-01-03 09:01", true},
		{daily, "2030-01-01 00:00", "2026-01-03 09:01", "2026-01-03 09:01", true}, // the clock had been wrong
		{six, "2026-01-01 00:00", "2026-01-01 05:59", "2026-01-01 06:00", false},
		{six, "2026-01-01 00:00", "2026-01-01 06:00", "2026-01-01 06:00", true},
	} {
		last, now := at(t, z, x.last), at(t, z, x.now)
		if d := x.s.Due(last, now); d != x.due {
			t.Errorf("%+v last %s now %s: %v", x.s, x.last, x.now, d)
		}
		if n := x.s.Next(last, now); !n.Equal(at(t, z, x.next)) {
			t.Errorf("%+v last %s now %s: next %s, expected %s", x.s, x.last, x.now, n, x.next)
		}
	}
	for _, m := range []string{Auto, Manual} {
		if (S{Mode: m}).Due(time.Time{}, time.Now()) || !(S{Mode: m}).Next(time.Time{}, time.Now()).IsZero() {
			t.Error(m)
		}
	}
}

// A minute at a time over a whole year with clock changes: once per day, at the time chosen.
func TestClockChanges(t *testing.T) {
	z, err := time.LoadLocation("Europe/Madrid")
	if err != nil {
		t.Skip(err)
	}
	s := S{Mode: Days, Every: 1, Times: []string{"02:30"}, Since: at(t, z, "2026-01-01 00:00")}
	last, n := s.Since, 0
	for now := s.Since; now.Before(at(t, z, "2027-01-01 00:00")); now = now.Add(5 * time.Minute) {
		if s.Due(last, now) {
			last = now
			n++
		}
	}
	if n != 365 {
		t.Error(n)
	}
}

func TestCheck(t *testing.T) {
	now := time.Now()
	for _, x := range []S{{}, {Mode: "x"}, {Mode: Hours}, {Mode: Hours, Every: 25}, {Mode: Hours, Every: -1}, {Mode: Week, Times: []string{"10:00"}}, {Mode: Week, Week: []int{7}, Times: []string{"10:00"}},
		{Mode: Week, Week: []int{-1}, Times: []string{"10:00"}}, {Mode: Week, Week: []int{1}}, {Mode: Days, Every: 0, Times: []string{"10:00"}}, {Mode: Days, Every: 31, Times: []string{"10:00"}},
		{Mode: Days, Every: 1, Times: []string{"24:00"}}, {Mode: Days, Every: 1, Times: []string{"9:00"}}, {Mode: Days, Every: 1, Times: []string{"10:60"}}, {Mode: Days, Every: 1, Times: []string{""}},
		{Mode: Days, Every: 1, Times: []string{"01:00", "02:00", "03:00", "04:00", "05:00", "06:00", "07:00"}}} {
		if err := x.Check(now); err == nil {
			t.Errorf("accepted %+v", x)
		}
	}
	s := S{Mode: Week, Every: 9, Week: []int{5, 1, 5}, Times: []string{"18:00", "09:00", "18:00"}}
	if err := s.Check(now); err != nil || s.Every != 0 || len(s.Week) != 2 || s.Times[0] != "09:00" || len(s.Times) != 2 {
		t.Error(s, err)
	}
	if d := s.Describe().String(); d != "Monday, Friday at 09:00, 18:00" {
		t.Error(d)
	}
}
