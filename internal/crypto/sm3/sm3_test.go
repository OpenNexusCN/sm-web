package sm3

import (
	"encoding/hex"
	"testing"
)

func TestVectors(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"abc", "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"},
		{"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd",
			"debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"},
	}
	for _, tc := range tests {
		h := New()
		_, _ = h.Write([]byte(tc.in))
		got := hex.EncodeToString(h.Sum(nil))
		if got != tc.want {
			t.Fatalf("SM3(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestIncrementalAndReset(t *testing.T) {
	h := New()
	for _, p := range []string{"ab", "c"} {
		_, _ = h.Write([]byte(p))
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0" {
		t.Fatalf("incremental = %s", got)
	}
	h.Reset()
	_, _ = h.Write([]byte("abc"))
	if got := hex.EncodeToString(h.Sum(nil)); got != "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0" {
		t.Fatalf("reset = %s", got)
	}
}
