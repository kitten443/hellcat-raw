package vlessenc

import (
	"strings"
	"testing"
)

const testEncKey = "eciS-w3z3fI_3FZUg4LBFQbdrH-ah3QFt_I4QPtdt1E"

func TestFromString(t *testing.T) {
	for _, raw := range []string{"", "none"} {
		inst, err := FromString(raw)
		if err != nil || inst != nil {
			t.Fatalf("FromString(%q) = %v, %v", raw, inst, err)
		}
	}
	inst, err := FromString("mlkem768x25519plus.native.0rtt." + testEncKey)
	if err != nil {
		t.Fatal(err)
	}
	if inst == nil || inst.XorMode != 0 || inst.Seconds != 1 || len(inst.NfsPKeysBytes) != 1 || len(inst.NfsPKeysBytes[0]) != 32 {
		t.Fatalf("unexpected instance: %+v", inst)
	}
	inst, err = FromString("mlkem768x25519plus.xorpub.1rtt.100-111-1111.75-0-111.50-0-3333." + testEncKey)
	if err != nil {
		t.Fatal(err)
	}
	if inst == nil || inst.XorMode != 1 || inst.Seconds != 0 || len(inst.PaddingLens) != 2 || len(inst.PaddingGaps) != 1 {
		t.Fatalf("unexpected padded instance: %+v", inst)
	}
	for _, raw := range []string{"foo", "mlkem768x25519plus.bad.0rtt." + testEncKey, "mlkem768x25519plus.native.0rtt.bad"} {
		if _, err := FromString(raw); err == nil {
			t.Fatalf("FromString(%q) expected error", raw)
		}
	}
}

func TestParsePadding(t *testing.T) {
	var lens, gaps [][3]int
	if err := ParsePadding("100-111-1111.75-0-111.50-0-3333", &lens, &gaps); err != nil {
		t.Fatal(err)
	}
	if len(lens) != 2 || len(gaps) != 1 || lens[0] != [3]int{100, 111, 1111} {
		t.Fatalf("lens=%v gaps=%v", lens, gaps)
	}
	if err := ParsePadding("bad", &lens, &gaps); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("expected padding error, got %v", err)
	}
}
