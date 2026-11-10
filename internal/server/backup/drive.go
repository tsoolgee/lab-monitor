package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Off-site copy: every backup is also written, ENCRYPTED, to a second folder —
// typically a Google Drive for Desktop folder (G:\My Drive\...), which uploads it.
// The database holds the CA and signing keys and password hashes, so the copy
// that leaves the machine is AES-256-GCM encrypted with a key derived (Argon2id)
// from the backup password set in the admin panel.
//
// File format: "KIOSKBK1" | salt(16) | nonce(12) | ciphertext+tag

const encMagic = "KIOSKBK1"
const encSuffix = ".db.enc"

func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 1, 32)
}

// Encrypt encrypts plain with password.
func Encrypt(plain []byte, password string) ([]byte, error) {
	if len(password) < 8 {
		return nil, errors.New("backup password must be at least 8 characters")
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(deriveKey(password, salt))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	out := append([]byte(encMagic), salt...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plain, []byte(encMagic)), nil
}

// Decrypt reverses Encrypt; a wrong password or a modified file fails.
func Decrypt(data []byte, password string) ([]byte, error) {
	if len(data) < len(encMagic)+16+12+16 || string(data[:len(encMagic)]) != encMagic {
		return nil, errors.New("not an encrypted kiosk backup")
	}
	salt := data[len(encMagic) : len(encMagic)+16]
	nonce := data[len(encMagic)+16 : len(encMagic)+28]
	blk, err := aes.NewCipher(deriveKey(password, salt))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, data[len(encMagic)+28:], []byte(encMagic))
	if err != nil {
		return nil, errors.New("wrong backup password or damaged file")
	}
	return plain, nil
}

// IsEncrypted reports whether a file is an encrypted backup.
func IsEncrypted(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, len(encMagic))
	io.ReadFull(f, b)
	return string(b) == encMagic
}

// copyOffsite writes an encrypted copy of the backup at src into dir.
func copyOffsite(src, dir, password string, keepDays int64) (string, error) {
	plain, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	enc, err := Encrypt(plain, password)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := strings.TrimSuffix(filepath.Base(src), suffix) + encSuffix
	dst := filepath.Join(dir, name)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, enc, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", err
	}
	pruneEnc(dir, keepDays)
	return dst, nil
}

func pruneEnc(dir string, keepDays int64) {
	if keepDays <= 0 {
		return
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), encSuffix) {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.ModTime().Unix() < nowUnix()-keepDays*86400 {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
