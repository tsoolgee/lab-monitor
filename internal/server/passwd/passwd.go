// Package passwd hashes and verifies passwords with Argon2id (spec SEC-V3).
//
// Hashes are stored as PHC strings:
//
//	$argon2id$v=19$m=19456,t=2,p=1$<salt b64>$<hash b64>
//
// Parameters are read back from the string, so they can be raised later
// without breaking old hashes (NeedsRehash tells when to upgrade one).
package passwd

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params for Argon2id. Default follows the OWASP minimum (19 MiB, t=2, p=1),
// which stays fast on weak lab machines.
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	SaltLen   int
	KeyLen    uint32
}

var Default = Params{MemoryKiB: 19 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}

// Strong is used for hashes that leave the server (the kiosk exit password is
// sent to stations inside the signed policy, so it must resist offline guessing).
var Strong = Params{MemoryKiB: 64 * 1024, Time: 3, Threads: 1, SaltLen: 16, KeyLen: 32}

var ErrMalformed = errors.New("malformed password hash")

var b64 = base64.RawStdEncoding

// Hash returns a PHC string for password using p.
func Hash(password string, p Params) (string, error) {
	if password == "" {
		return "", errors.New("empty password")
	}
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, p.KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.MemoryKiB, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

func parse(encoded string) (Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return Params{}, nil, nil, ErrMalformed
	}
	var ver int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &ver); err != nil || ver != argon2.Version {
		return Params{}, nil, nil, ErrMalformed
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.MemoryKiB, &p.Time, &p.Threads); err != nil {
		return Params{}, nil, nil, ErrMalformed
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return Params{}, nil, nil, ErrMalformed
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) < 16 {
		return Params{}, nil, nil, ErrMalformed
	}
	if p.MemoryKiB == 0 || p.Time == 0 || p.Threads == 0 || p.MemoryKiB > 1<<21 || p.Time > 64 {
		return Params{}, nil, nil, ErrMalformed
	}
	p.SaltLen, p.KeyLen = len(salt), uint32(len(key))
	return p, salt, key, nil
}

// Verify reports whether password matches encoded. A malformed or empty hash never matches.
func Verify(password, encoded string) bool {
	p, salt, key, err := parse(encoded)
	if err != nil || password == "" {
		// spend comparable time so a missing user is not distinguishable by timing
		argon2.IDKey([]byte("x"), []byte("dummysaltdummysa"), Default.Time, Default.MemoryKiB, Default.Threads, Default.KeyLen)
		return false
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, p.KeyLen)
	return subtle.ConstantTimeCompare(got, key) == 1
}

// NeedsRehash reports whether encoded was made with weaker parameters than want.
func NeedsRehash(encoded string, want Params) bool {
	p, _, _, err := parse(encoded)
	return err != nil || p.MemoryKiB < want.MemoryKiB || p.Time < want.Time || p.KeyLen < want.KeyLen
}

// CheckHash validates an argon2id PHC string and that it is at least as strong as min.
func CheckHash(encoded string, min Params) error {
	p, _, _, err := parse(encoded)
	if err != nil {
		return err
	}
	if p.MemoryKiB < min.MemoryKiB || p.Time < min.Time || p.KeyLen < min.KeyLen || p.SaltLen < 16 {
		return errors.New("password hash parameters too weak")
	}
	return nil
}
