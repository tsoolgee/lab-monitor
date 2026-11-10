// Package totp implements RFC 6238 time-based one-time passwords
// (SHA-1, 6 digits, 30 s) — what Google Authenticator and similar apps use.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	Period = 30
	Digits = 6
	// Skew accepts the previous and next code too (clock differences).
	Skew = 1
)

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random base32 secret (160 bits).
func NewSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return enc.EncodeToString(b)
}

// Code returns the code for a time step.
func Code(secret string, step int64) (string, error) {
	key, err := enc.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000), nil
}

// Step is the time step at t.
func Step(t time.Time) int64 { return t.Unix() / Period }

// Verify checks code at time now and returns the matched step (to block reuse).
func Verify(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != Digits {
		return 0, false
	}
	cur := Step(now)
	for d := int64(-Skew); d <= Skew; d++ {
		want, err := Code(secret, cur+d)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return cur + d, true
		}
	}
	return 0, false
}

// URL is the otpauth:// link shown as a QR code when enrolling.
func URL(issuer, account, secret string) string {
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	v.Set("digits", fmt.Sprint(Digits))
	v.Set("period", fmt.Sprint(Period))
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + v.Encode()
}
