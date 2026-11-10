package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"

	"lab-monitor/internal/protocol"
)

// Signer is the Ed25519 key that signs commands and policies (SEC-C3, FR-E2).
type Signer struct {
	KeyID string
	Priv  ed25519.PrivateKey
}

// KeyIDOf is a short stable ID for a public key.
func KeyIDOf(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// NewSigner makes a fresh signing key.
func NewSigner() (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Signer{KeyID: KeyIDOf(pub), Priv: priv}, nil
}

// Encode returns the private seed as base64 (for storage).
func (s *Signer) Encode() string { return base64.StdEncoding.EncodeToString(s.Priv.Seed()) }

// DecodeSigner reverses Encode.
func DecodeSigner(b64 string) (*Signer, error) {
	seed, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("bad signing key")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &Signer{KeyID: KeyIDOf(priv.Public().(ed25519.PublicKey)), Priv: priv}, nil
}

// Public returns the public half.
func (s *Signer) Public() ed25519.PublicKey { return s.Priv.Public().(ed25519.PublicKey) }

// Sign signs v under tag.
func (s *Signer) Sign(tag string, v any) (protocol.Signed, error) {
	return protocol.Sign(tag, s.KeyID, s.Priv, v)
}

// PublicKeyB64 is how stations receive trusted keys.
func (s *Signer) PublicKeyB64() string { return base64.StdEncoding.EncodeToString(s.Public()) }

// KeyringFrom builds a station keyring from base64 public keys.
func KeyringFrom(pubs ...string) (protocol.Keyring, error) {
	k := protocol.Keyring{}
	for _, p := range pubs {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("bad public key")
		}
		k[KeyIDOf(b)] = ed25519.PublicKey(b)
	}
	return k, nil
}
