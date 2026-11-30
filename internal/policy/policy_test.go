package policy_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"gosung/internal/policy"
)

const exampleYAML = `timezone: America/New_York
reward_minutes: 30
daily_cutoff: "19:00"
`

func TestParseYAML(t *testing.T) {
	for _, zone := range []string{"America/New_York", "UTC", "America/Argentina/Buenos_Aires"} {
		t.Run(zone, func(t *testing.T) {
			p := parsePolicy(t, zone)
			cutoff, err := p.DailyCutoff(instant(t, "2024-02-15T17:00:00Z"))
			if err != nil || cutoff.Location().String() != zone || cutoff.Format("15:04:05") != "19:00:00" {
				t.Fatalf("DailyCutoff() = %v in %s, %v; want 19:00 in %s", cutoff, cutoff.Location(), err, zone)
			}
		})
	}
}

func TestStorageIdentity(t *testing.T) {
	p := parsePolicy(t, "America/New_York")
	if id, err := p.StorageIdentity(); err != nil || id != "America/New_York|30|19:00" {
		t.Fatalf("storage identity = %q, %v", id, err)
	}
	if id, err := (policy.Policy{}).StorageIdentity(); id != "" || !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Fatalf("zero policy storage identity = %q, %v", id, err)
	}
}

func TestParseYAMLRejectsInvalidPolicy(t *testing.T) {
	withZone := func(value string) string {
		return strings.Replace(exampleYAML, "America/New_York", value, 1)
	}
	withMinutes := func(value string) string {
		return strings.Replace(exampleYAML, "reward_minutes: 30", "reward_minutes: "+value, 1)
	}
	withCutoff := func(value string) string {
		return strings.Replace(exampleYAML, `"19:00"`, value, 1)
	}
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{"empty", "", "decode policy YAML"},
		{"malformed", "timezone: [America/New_York\n", "decode policy YAML"},
		{"trailing malformed document", exampleYAML + "---\n[", "decode trailing policy YAML"},
		{"extra document", exampleYAML + "---\n{}\n", "exactly one document"},
		{"wrong root", "[timezone, reward_minutes, daily_cutoff]", "must be a mapping"},
		{"non-string key", exampleYAML + "1: x\n", "must be a string"},
		{"unknown field", exampleYAML + "activity: chrome\n", `unknown policy field "activity"`},
		{"duplicate field", exampleYAML + "timezone: UTC\n", `duplicate policy field "timezone"`},
		{"duplicate identical field", exampleYAML + "reward_minutes: 30\n", `duplicate policy field "reward_minutes"`},
		{"merge key", exampleYAML + "<<: {timezone: UTC}\n", "must be a string"},
		{"alias value", "timezone: &zone UTC\nreward_minutes: 30\ndaily_cutoff: *zone\n", `field "daily_cutoff" must be a literal`},
		{"missing timezone", "reward_minutes: 30\ndaily_cutoff: '19:00'\n", `missing required policy field "timezone"`},
		{"missing minutes", "timezone: UTC\ndaily_cutoff: '19:00'\n", `missing required policy field "reward_minutes"`},
		{"missing cutoff", "timezone: UTC\nreward_minutes: 30\n", `missing required policy field "daily_cutoff"`},
		{"unknown timezone", withZone("America/Not_A_Zone"), "load policy timezone"},
		{"empty timezone", withZone(`""`), "slash-qualified IANA timezone"},
		{"null timezone", withZone("null"), `field "timezone" must be a literal`},
		{"host local timezone", withZone("Local"), "slash-qualified IANA timezone"},
		{"abbreviated timezone", withZone("EST"), "slash-qualified IANA timezone"},
		{"fixed offset", withZone(`"-05:00"`), "slash-qualified IANA timezone"},
		{"timezone path variant", withZone("America//New_York"), "slash-qualified IANA timezone"},
		{"timezone POSIX tree", withZone("posix/America/New_York"), "slash-qualified IANA timezone"},
		{"timezone leap-second tree", withZone("right/America/New_York"), "slash-qualified IANA timezone"},
		{"wrong duration", withMinutes("45"), "reward_minutes must be 30"},
		{"negative duration", withMinutes("-30"), "reward_minutes must be 30"},
		{"hex duration", withMinutes("0x1e"), "reward_minutes must be 30"},
		{"float duration", withMinutes("30.0"), `field "reward_minutes" must be a literal`},
		{"string duration", withMinutes(`"30"`), `field "reward_minutes" must be a literal`},
		{"wrong cutoff", withCutoff(`"18:00"`), "daily_cutoff must be 19:00"},
		{"out-of-range cutoff", withCutoff(`"25:00"`), "daily_cutoff must be 19:00"},
		{"cutoff with seconds", withCutoff(`"19:00:00"`), "daily_cutoff must be 19:00"},
		{"numeric cutoff", withCutoff("1900"), `field "daily_cutoff" must be a literal`},
	}
	at := instant(t, "2024-02-15T15:00:00Z")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := policy.ParseYAML([]byte(tt.yaml))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParseYAML() error = %v; want %q", err, tt.wantErr)
			}
			deadline, err := p.RedemptionDeadline(at)
			if !deadline.IsZero() || !errors.Is(err, policy.ErrInvalidPolicy) {
				t.Fatalf("invalid policy RedemptionDeadline() = %v, %v", deadline, err)
			}
		})
	}
}

func TestRedemptionDeadline(t *testing.T) {
	p := parsePolicy(t, "America/New_York")
	cutoff := instant(t, "2024-02-15T19:00:00-05:00")
	tests := []struct {
		name string
		at   string
		want string
	}{
		{"morning", "10:00:00", "10:30:00"},
		{"one minute before cap applies", "18:29:00", "18:59:00"},
		{"exactly thirty minutes remain", "18:30:00", "19:00:00"},
		{"fifteen minutes remain", "18:45:00", "19:00:00"},
		{"last nanosecond", "18:59:59.999999999", "19:00:00"},
		{"at cutoff", "19:00:00", ""},
		{"after cutoff", "19:00:00.000000001", ""},
		{"late evening", "23:59:59", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			at := instant(t, "2024-02-15T"+tt.at+"-05:00")
			got, err := p.RedemptionDeadline(at)
			if tt.want == "" {
				if !got.IsZero() || !errors.Is(err, policy.ErrCutoffReached) {
					t.Fatalf("RedemptionDeadline(%v) = %v, %v; want zero deadline and cutoff error", at, got, err)
				}
				return
			}
			want := instant(t, "2024-02-15T"+tt.want+"-05:00")
			checkTime(t, "RedemptionDeadline", got, err, want, "America/New_York")
			if !got.After(at) || got.After(cutoff) {
				t.Fatalf("deadline %v is outside the interval after %v through %v", got, at, cutoff)
			}
		})
	}
}

func TestPolicyTimezoneAndCalendarRollover(t *testing.T) {
	const zone = "America/New_York"
	p := parsePolicy(t, zone)
	midnight := instant(t, "2024-03-01T05:00:00Z")
	before := midnight.Add(-time.Nanosecond)
	for _, inputZone := range []*time.Location{time.UTC, time.FixedZone("UTC+09", 9*60*60), time.FixedZone("UTC-10", -10*60*60)} {
		t.Run(inputZone.String(), func(t *testing.T) {
			at := before.In(inputZone)
			day, err := p.CalendarDay(at)
			if want := (policy.Date{Year: 2024, Month: time.February, Day: 29}); err != nil || day != want {
				t.Fatalf("CalendarDay(%v) = %+v, %v; want %+v", at, day, err, want)
			}
			got, err := p.NextLocalMidnight(at)
			checkTime(t, "NextLocalMidnight", got, err, midnight, zone)
			at = midnight.In(inputZone)
			day, err = p.CalendarDay(at)
			if want := (policy.Date{Year: 2024, Month: time.March, Day: 1}); err != nil || day != want {
				t.Fatalf("CalendarDay(%v) = %+v, %v; want %+v", at, day, err, want)
			}
			got, err = p.DailyCutoff(at)
			checkTime(t, "DailyCutoff", got, err, instant(t, "2024-03-02T00:00:00Z"), zone)
			got, err = p.RedemptionDeadline(at)
			checkTime(t, "RedemptionDeadline", got, err, midnight.Add(30*time.Minute), zone)
		})
	}
}

func TestDaylightSavingTransitions(t *testing.T) {
	const zone = "America/New_York"
	p := parsePolicy(t, zone)
	tests := []struct {
		name         string
		dayStart     string
		nextMidnight string
		cutoff       string
		redemption   string
		deadline     string
		dayLength    time.Duration
	}{
		{
			name:         "spring",
			dayStart:     "2024-03-10T05:00:00Z",
			nextMidnight: "2024-03-11T04:00:00Z",
			cutoff:       "2024-03-10T23:00:00Z",
			redemption:   "2024-03-10T01:45:00-05:00",
			deadline:     "2024-03-10T03:15:00-04:00",
			dayLength:    23 * time.Hour,
		},
		{
			name:         "autumn",
			dayStart:     "2024-11-03T04:00:00Z",
			nextMidnight: "2024-11-04T05:00:00Z",
			cutoff:       "2024-11-04T00:00:00Z",
			redemption:   "2024-11-03T01:45:00-04:00",
			deadline:     "2024-11-03T01:15:00-05:00",
			dayLength:    25 * time.Hour,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			at := instant(t, tt.dayStart)
			got, err := p.NextLocalMidnight(at)
			checkTime(t, "NextLocalMidnight", got, err, instant(t, tt.nextMidnight), zone)
			if length := got.Sub(at); length != tt.dayLength {
				t.Fatalf("local day length = %v; want %v", length, tt.dayLength)
			}
			got, err = p.DailyCutoff(at)
			checkTime(t, "DailyCutoff", got, err, instant(t, tt.cutoff), zone)
			got, err = p.RedemptionDeadline(instant(t, tt.redemption))
			checkTime(t, "RedemptionDeadline", got, err, instant(t, tt.deadline), zone)
		})
	}
}

func TestUnusualMidnightBoundaries(t *testing.T) {
	tests := []struct {
		name string
		zone string
		at   string
		want string
	}{
		{"skipped midnight", "America/Havana", "2024-03-09T23:59:59-05:00", "2024-03-10T01:00:00-04:00"},
		{"repeated midnight", "America/Havana", "2024-11-02T23:59:59-04:00", "2024-11-03T00:00:00-04:00"},
		{"skipped date", "Pacific/Apia", "2011-12-29T23:59:59-10:00", "2011-12-31T00:00:00+14:00"},
		{"future leap year end", "America/New_York", "2040-12-31T00:00:00-05:00", "2041-01-01T00:00:00-05:00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := parsePolicy(t, tt.zone)
			got, err := p.NextLocalMidnight(instant(t, tt.at))
			checkTime(t, "NextLocalMidnight", got, err, instant(t, tt.want), tt.zone)
		})
	}
}

func TestRepeatedCutoffDoesNotReopenRedemption(t *testing.T) {
	const zone = "Pacific/Kwajalein"
	p := parsePolicy(t, zone)
	at := instant(t, "1969-09-30T02:00:00-12:00")
	cutoff, err := p.DailyCutoff(at)
	checkTime(t, "DailyCutoff", cutoff, err, instant(t, "1969-09-30T19:00:00+11:00"), zone)
	deadline, err := p.RedemptionDeadline(at)
	if !deadline.IsZero() || !errors.Is(err, policy.ErrCutoffReached) {
		t.Fatalf("RedemptionDeadline(%v) = %v, %v; want zero deadline and cutoff error", at, deadline, err)
	}
}

func TestZeroPolicy(t *testing.T) {
	var p policy.Policy
	at := instant(t, "2024-02-15T15:00:00Z")
	if day, err := p.CalendarDay(at); day != (policy.Date{}) || !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Fatalf("zero policy CalendarDay() = %+v, %v", day, err)
	}
	for _, tt := range []struct {
		name string
		calc func(time.Time) (time.Time, error)
	}{
		{"DailyCutoff", p.DailyCutoff},
		{"NextLocalMidnight", p.NextLocalMidnight},
		{"RedemptionDeadline", p.RedemptionDeadline},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := tt.calc(at); !got.IsZero() || !errors.Is(err, policy.ErrInvalidPolicy) {
				t.Fatalf("zero policy %s() = %v, %v", tt.name, got, err)
			}
		})
	}
}

func parsePolicy(t *testing.T, zone string) policy.Policy {
	t.Helper()
	p, err := policy.ParseYAML([]byte(strings.Replace(exampleYAML, "America/New_York", zone, 1)))
	if err != nil {
		t.Fatalf("ParseYAML(%s): %v", zone, err)
	}
	return p
}

func instant(t *testing.T, value string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func checkTime(t *testing.T, operation string, got time.Time, err error, want time.Time, zone string) {
	t.Helper()
	if err != nil || !got.Equal(want) || got.Location().String() != zone {
		t.Fatalf("%s() = %v in %s, %v; want %v in %s", operation, got, got.Location(), err, want, zone)
	}
}
