// Package protocol defines the server<->station messages and their signatures.
//
// Commands and policies are signed by the server with Ed25519 (spec SEC-C3,
// FR-E2). The signature covers a domain-separation tag plus the exact payload
// bytes, so a signed command can never be replayed as a policy or vice versa.
package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
)

// Domain tags: a signature for one kind is never valid for another.
const (
	TagCommand = "kiosk/command/v1"
	TagPolicy  = "kiosk/policy/v1"
)

// Signed is the wire form of any signed object.
type Signed struct {
	Tag     string          `json:"tag"`
	KeyID   string          `json:"kid"`
	Payload json.RawMessage `json:"payload"`
	Sig     []byte          `json:"sig"`
}

var (
	ErrBadSignature = errors.New("bad signature")
	ErrWrongTag     = errors.New("wrong signature tag")
	ErrUnknownKey   = errors.New("unknown signing key")
)

func signingInput(tag string, payload []byte) []byte {
	b := make([]byte, 0, len(tag)+1+len(payload))
	b = append(b, tag...)
	b = append(b, 0)
	return append(b, payload...)
}

// Sign marshals v and signs it under tag.
func Sign(tag, keyID string, priv ed25519.PrivateKey, v any) (Signed, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Tag: tag, KeyID: keyID, Payload: payload,
		Sig: ed25519.Sign(priv, signingInput(tag, payload))}, nil
}

// Keyring maps key IDs to trusted public keys (supports rotation with overlap).
type Keyring map[string]ed25519.PublicKey

// Open verifies s against the keyring and the expected tag, then unmarshals into out.
func (k Keyring) Open(s Signed, tag string, out any) error {
	if s.Tag != tag {
		return ErrWrongTag
	}
	pub, ok := k[s.KeyID]
	if !ok {
		return ErrUnknownKey
	}
	if len(s.Sig) != ed25519.SignatureSize || !ed25519.Verify(pub, signingInput(tag, s.Payload), s.Sig) {
		return ErrBadSignature
	}
	if err := json.Unmarshal(s.Payload, out); err != nil {
		return fmt.Errorf("payload: %w", err)
	}
	return nil
}
