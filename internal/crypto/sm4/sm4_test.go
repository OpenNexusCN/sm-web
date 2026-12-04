package sm4

import (
	"encoding/hex"
	"testing"
)

func TestVector(t *testing.T) {
	key := mustHex(t, "0123456789abcdeffedcba9876543210")
	plain := mustHex(t, "0123456789abcdeffedcba9876543210")
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, BlockSize)
	c.Encrypt(dst, plain)
	if got := hex.EncodeToString(dst); got != "681edf34d206965e86b3e94f536e4246" {
		t.Fatalf("ciphertext = %s", got)
	}
	back := make([]byte, BlockSize)
	c.Decrypt(back, dst)
	if hex.EncodeToString(back) != hex.EncodeToString(plain) {
		t.Fatalf("decrypt = %s", hex.EncodeToString(back))
	}
}

func TestBadKeySize(t *testing.T) {
	if _, err := NewCipher(make([]byte, 15)); err == nil {
		t.Fatal("expected key size error")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
