package unixwire

import (
	"errors"
	"strings"
	"testing"
)

func TestStrictObjectAndFrame(t *testing.T) {
	for _, wire := range []string{
		`{"v":1,"v":2}`, `{"v":null}`, `{"v":1} {}`, "[1]", "{",
		"{\"v\":\"" + string([]byte{255}) + "\"}",
	} {
		if _, ok := Object([]byte(wire)); ok {
			t.Errorf("accepted invalid object %q", wire)
		}
	}
	raw, err := ReadFrame(strings.NewReader("{\"v\":1}\n"))
	if err != nil || !MatchesObject(raw, []string{"v"}) {
		t.Fatalf("framed object %q: %v", raw, err)
	}
	if _, err := ReadFrame(strings.NewReader(strings.Repeat(" ", MaxFrameBytes))); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized frame = %v", err)
	}
	if _, err := EncodeFrame(strings.Repeat("x", MaxFrameBytes)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized response = %v", err)
	}
}
