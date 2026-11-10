package totp

import (
	"encoding/base32"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1 key "12345678901234567890", 8-digit values truncated to 6.
func TestRFCVectors(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		got, err := Code(secret, ts/Period)
		if err != nil || got != want {
			t.Errorf("t=%d got %s want %s", ts, got, want)
		}
	}
}

func TestVerifySkew(t *testing.T) {
	s := NewSecret()
	now := time.Unix(1_800_000_000, 0)
	prev, _ := Code(s, Step(now)-1)
	old, _ := Code(s, Step(now)-3)
	if step, ok := Verify(s, prev, now); !ok || step != Step(now)-1 {
		t.Fatal("previous step should pass")
	}
	if _, ok := Verify(s, old, now); ok {
		t.Fatal("old code accepted")
	}
	if _, ok := Verify(s, "12345", now); ok {
		t.Fatal("short code")
	}
}
