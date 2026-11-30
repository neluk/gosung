// Package policy validates Gosung's prototype policy and calculates local deadlines.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	rewardMinutes = 30
	cutoffHour    = 19
)

// ErrInvalidPolicy indicates that a calculation used an uninitialized policy.
var ErrInvalidPolicy = errors.New("policy is uninitialized")

// ErrCutoffReached indicates that redemption cannot start on the given date.
var ErrCutoffReached = errors.New("redemption is at or after the daily cutoff")

// Policy is an immutable, validated prototype policy. Its zero value is invalid.
type Policy struct {
	location *time.Location
}

// Date identifies a calendar day in the policy timezone.
type Date struct {
	Year  int
	Month time.Month
	Day   int
}

// StorageIdentity identifies the policy configuration for durable lifecycle data.
func (p Policy) StorageIdentity() (string, error) {
	if p.location == nil {
		return "", ErrInvalidPolicy
	}
	return fmt.Sprintf("%s|%d|%02d:00", p.location, rewardMinutes, cutoffHour), nil
}

// ParseYAML validates a single policy document with all fields explicitly set.
func ParseYAML(data []byte) (Policy, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return Policy{}, fmt.Errorf("decode policy YAML: %w", err)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		if err != nil {
			return Policy{}, fmt.Errorf("decode trailing policy YAML: %w", err)
		}
		return Policy{}, errors.New("policy YAML must contain exactly one document")
	}

	root := document.Content[0]
	if root.Kind != yaml.MappingNode || root.ShortTag() != "!!map" {
		return Policy{}, errors.New("policy YAML must be a mapping")
	}
	fields := make(map[string]*yaml.Node, 3)
	for i := 0; i < len(root.Content); i += 2 {
		key, value := root.Content[i], root.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
			return Policy{}, fmt.Errorf("policy field on line %d must be a string", key.Line)
		}
		switch key.Value {
		case "timezone", "reward_minutes", "daily_cutoff":
		default:
			return Policy{}, fmt.Errorf("unknown policy field %q", key.Value)
		}
		if fields[key.Value] != nil {
			return Policy{}, fmt.Errorf("duplicate policy field %q", key.Value)
		}
		fields[key.Value] = value
	}

	zone, err := scalar(fields, "timezone", "!!str")
	if err != nil {
		return Policy{}, err
	}
	minutes, err := scalar(fields, "reward_minutes", "!!int")
	if err != nil {
		return Policy{}, err
	}
	if minutes != fmt.Sprint(rewardMinutes) {
		return Policy{}, fmt.Errorf("reward_minutes must be %d", rewardMinutes)
	}
	cutoff, err := scalar(fields, "daily_cutoff", "!!str")
	if err != nil {
		return Policy{}, err
	}
	if cutoff != fmt.Sprintf("%02d:00", cutoffHour) {
		return Policy{}, fmt.Errorf("daily_cutoff must be %02d:00", cutoffHour)
	}
	area, _, qualified := strings.Cut(zone, "/")
	if zone != "UTC" && (!qualified || area == "posix" || area == "right" || path.Clean(zone) != zone) {
		return Policy{}, errors.New("timezone must be UTC or a slash-qualified IANA timezone")
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		return Policy{}, fmt.Errorf("load policy timezone %q: %w", zone, err)
	}
	return Policy{location: location}, nil
}

func scalar(fields map[string]*yaml.Node, name, tag string) (string, error) {
	node := fields[name]
	if node == nil {
		return "", fmt.Errorf("missing required policy field %q", name)
	}
	if node.Kind != yaml.ScalarNode || node.ShortTag() != tag {
		return "", fmt.Errorf("policy field %q must be a literal YAML %s", name, strings.TrimPrefix(tag, "!!"))
	}
	return node.Value, nil
}

// CalendarDay returns the local calendar date containing at.
func (p Policy) CalendarDay(at time.Time) (Date, error) {
	if p.location == nil {
		return Date{}, ErrInvalidPolicy
	}
	year, month, day := at.In(p.location).Date()
	return Date{Year: year, Month: month, Day: day}, nil
}

// DailyCutoff returns the first instant at or past 19:00 on the local date of at.
func (p Policy) DailyCutoff(at time.Time) (time.Time, error) {
	day, err := p.CalendarDay(at)
	if err != nil {
		return time.Time{}, err
	}
	wall := time.Date(day.Year, day.Month, day.Day, cutoffHour, 0, 0, 0, time.UTC)
	// IANA offsets are within 24 hours of UTC. Start before any occurrence of wall.
	return p.civilBoundary(wall, wall.Add(-24*time.Hour)), nil
}

// NextLocalMidnight returns the first instant after at on a later local date.
func (p Policy) NextLocalMidnight(at time.Time) (time.Time, error) {
	day, err := p.CalendarDay(at)
	if err != nil {
		return time.Time{}, err
	}
	wall := time.Date(day.Year, day.Month, day.Day+1, 0, 0, 0, 0, time.UTC)
	return p.civilBoundary(wall, at), nil
}

// civilBoundary finds the first instant at or after from whose local wall time
// is at or past wall. wall encodes the target date and clock time in UTC.
func (p Policy) civilBoundary(wall, from time.Time) time.Time {
	cursor := from.In(p.location)
	for {
		_, offset := cursor.Zone()
		candidate := wall.Add(-time.Duration(offset) * time.Second).In(p.location)
		if !candidate.After(cursor) {
			return cursor
		}
		_, end := cursor.ZoneBounds()
		if end.IsZero() {
			return candidate
		}
		if !end.After(cursor) {
			// Go's extrapolated bounds can end a leap year one day early.
			end = time.Date(cursor.UTC().Year()+1, time.January, 1, 0, 0, 0, 0, time.UTC).In(p.location)
		}
		if candidate.Before(end) {
			return candidate
		}
		cursor = end
	}
}

// RedemptionDeadline returns the earlier of 30 minutes after at and cutoff.
// Redemption at or after cutoff returns ErrCutoffReached and a zero deadline.
func (p Policy) RedemptionDeadline(at time.Time) (time.Time, error) {
	cutoff, err := p.DailyCutoff(at)
	if err != nil {
		return time.Time{}, err
	}
	if !at.Before(cutoff) {
		return time.Time{}, ErrCutoffReached
	}
	deadline := at.In(p.location).Add(rewardMinutes * time.Minute)
	if cutoff.Before(deadline) {
		return cutoff, nil
	}
	return deadline, nil
}
