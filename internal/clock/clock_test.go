package clock

import (
	"math"
	"testing"
	"time"
)

func TestObservationValidation(t *testing.T) {
	valid := Observation{
		Wall: time.Date(1969, 1, 1, 0, 0, 0, 0, time.UTC), BootID: "11111111-1111-4111-8111-111111111111",
		BootBefore: time.Duration(math.MaxInt64) - MaxSampleSpan, BootAfter: math.MaxInt64,
	}
	if err := valid.Validate(); err != nil || valid.Midpoint() != valid.BootAfter-MaxSampleSpan/2 {
		t.Fatalf("valid extreme clock bracket failed: %v", err)
	}
	for _, tt := range []struct {
		name   string
		change func(*Observation)
	}{
		{"missing wall", func(o *Observation) { o.Wall = time.Time{} }},
		{"invalid calendar range", func(o *Observation) { o.Wall = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"missing boot", func(o *Observation) { o.BootID = "" }},
		{"zero UUID", func(o *Observation) { o.BootID = "00000000-0000-0000-0000-000000000000" }},
		{"UUID without separators", func(o *Observation) { o.BootID = "111111110111104111081110111111111111" }},
		{"malformed UUID", func(o *Observation) { o.BootID = "z1111111-1111-4111-8111-111111111111" }},
		{"negative boot", func(o *Observation) { o.BootBefore = -1 }},
		{"reversed bracket", func(o *Observation) { o.BootAfter = 0 }},
		{"wide bracket", func(o *Observation) { o.BootBefore-- }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := valid
			tt.change(&o)
			if o.Validate() == nil {
				t.Fatal("accepted invalid observation")
			}
		})
	}
}
