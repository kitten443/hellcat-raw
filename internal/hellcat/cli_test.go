package hellcat

import (
	"testing"
	"time"
)

func TestDurationFlag(t *testing.T) {
	cases := map[string]time.Duration{
		"30s":    30 * time.Second,
		"1000":   1000 * time.Second,
		"16m40s": 1000 * time.Second,
		"0":      0,
		"0s":     0,
	}
	for raw, want := range cases {
		var f durationFlag
		if err := f.Set(raw); err != nil {
			t.Fatalf("Set(%q): %v", raw, err)
		}
		if f.d != want {
			t.Fatalf("Set(%q) = %v, want %v", raw, f.d, want)
		}
	}
	for _, raw := range []string{"", "abc", "-1", "1.5"} {
		var f durationFlag
		if err := f.Set(raw); err == nil {
			t.Fatalf("Set(%q) expected error, got %v", raw, f.d)
		}
	}
}
