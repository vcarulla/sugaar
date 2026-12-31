// Package dates checks the ones people write and the ones the lists bring. They are all
// year-month-day, so they compare as text.
package dates

import "time"

// Valid tells whether the day exists, within a range that makes sense for this program.
func Valid(s string) bool {
	t, err := time.Parse(time.DateOnly, s)
	return err == nil && t.Year() >= 1980 && t.Year() <= 2200
}

// Plus adds to a valid date. February 29 plus one year is March 1, same as in the page.
func Plus(s string, years, months, days int) string {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return ""
	}
	return t.AddDate(years, months, days).Format(time.DateOnly)
}

// O keeps the date if it is valid and not past `limit` (empty: no limit). Otherwise it returns `other`.
func O(s, limit, other string) string {
	if !Valid(s) || limit != "" && s > limit {
		return other
	}
	return s
}
