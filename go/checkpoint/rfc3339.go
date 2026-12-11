// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"regexp"
	"strconv"
	"time"
)

var rfc3339Shape = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?(Z|[+-]([0-9]{2}):([0-9]{2}))$`)

// parseIssuedAt reads a checkpoint's issued_at: an RFC 3339 date-time with a
// real calendar date, upper-case T and Z, no leap second and an offset of at
// most 23:59, whose UTC year is 0000 to 9999. Every library applies this rule;
// time.Parse alone also takes a comma, a one-digit hour and larger offsets.
func parseIssuedAt(text string) (time.Time, bool) {
	match := rfc3339Shape.FindStringSubmatch(text)
	if match == nil {
		return time.Time{}, false
	}
	// An absent offset ("Z") reads as 00:00.
	offsetHour, _ := strconv.Atoi(match[9])
	offsetMinute, _ := strconv.Atoi(match[10])
	if offsetHour > 23 || offsetMinute > 59 {
		return time.Time{}, false
	}
	// time.Parse refuses a date or a time of day that does not exist.
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}, false
	}
	if year := parsed.UTC().Year(); year < 0 || year > 9999 {
		return time.Time{}, false
	}
	return parsed, true
}
