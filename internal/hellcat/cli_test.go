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

func TestUpstreamRotation(t *testing.T) {
	ep := &Endpoint{
		Upstreams:   []ProxySpec{{Host: "a"}, {Host: "b"}, {Host: "c"}},
		ProxyRotate: true,
	}
	want := []string{"a", "b", "c", "a"}
	for _, w := range want {
		got := ep.upstreamChain()
		if len(got) != 1 || got[0].Host != w {
			t.Fatalf("upstreamChain() = %+v, want %s", got, w)
		}
	}
	ep.ProxyRotate = false
	if got := ep.upstreamChain(); len(got) != 3 {
		t.Fatalf("chain mode = %+v, want all 3", got)
	}
}

func TestIdlePoolSizes(t *testing.T) {
	if total, perHost := idlePoolSizes(1000); perHost != 1000 || total < 2000 {
		t.Fatalf("1000 workers: total=%d perHost=%d", total, perHost)
	}
	if total, perHost := idlePoolSizes(10); perHost != 128 || total != 512 {
		t.Fatalf("small run: total=%d perHost=%d", total, perHost)
	}
	if total, perHost := idlePoolSizes(100000); perHost != 4096 || total != 8192 {
		t.Fatalf("large run: total=%d perHost=%d", total, perHost)
	}
}
