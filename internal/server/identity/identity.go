// Package identity ties the CA and signing keys to the store: bootstrapping
// the server's keys, one-time enrollment tokens, certificate issue/renewal,
// revocation, and checking that an mTLS peer is a current, non-revoked station.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/server/store"
)

const (
	secretCACert   = "ca_cert_pem"
	secretCAKey    = "ca_key_pem"
	secretSignKey  = "sign_key"
	secretOldSigns = "sign_keys_retired" // newline-separated base64 public keys still trusted during rotation
)

// Identity is the server's trust root.
type Identity struct {
	st     *store.Store
	CA     *pki.CA
	Signer *pki.Signer
	// Retired public keys stations should still accept during a rotation overlap.
	Retired []string
}

// Load loads the CA and signing key from the store, creating them on first run.
func Load(ctx context.Context, st *store.Store) (*Identity, error) {
	id := &Identity{st: st}
	err := st.WithTx(ctx, func(t *store.Tx) error {
		cp, ok1, err := t.Secret(secretCACert)
		if err != nil {
			return err
		}
		kp, ok2, err := t.Secret(secretCAKey)
		if err != nil {
			return err
		}
		if ok1 && ok2 {
			if id.CA, err = pki.LoadCA([]byte(cp), []byte(kp)); err != nil {
				return err
			}
		} else {
			if id.CA, err = pki.NewCA(st.Now()); err != nil {
				return err
			}
			k, err := id.CA.KeyPEM()
			if err != nil {
				return err
			}
			if err := t.SetSecret(secretCACert, string(id.CA.CertPEM())); err != nil {
				return err
			}
			if err := t.SetSecret(secretCAKey, string(k)); err != nil {
				return err
			}
			if _, err := t.Audit(store.ActorSystem, "", "pki.ca_created", "", map[string]string{"fingerprint": pki.Fingerprint(id.CA.DER)}, ""); err != nil {
				return err
			}
		}
		sk, ok, err := t.Secret(secretSignKey)
		if err != nil {
			return err
		}
		if ok {
			if id.Signer, err = pki.DecodeSigner(sk); err != nil {
				return err
			}
		} else {
			if id.Signer, err = pki.NewSigner(); err != nil {
				return err
			}
			if err := t.SetSecret(secretSignKey, id.Signer.Encode()); err != nil {
				return err
			}
			if _, err := t.Audit(store.ActorSystem, "", "pki.sign_key_created", "", map[string]string{"kid": id.Signer.KeyID}, ""); err != nil {
				return err
			}
		}
		old, _, err := t.Secret(secretOldSigns)
		for _, l := range strings.Split(old, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				id.Retired = append(id.Retired, l)
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return id, nil
}

// TrustedSigningKeys is the list sent to stations (current first).
func (id *Identity) TrustedSigningKeys() []string {
	return append([]string{id.Signer.PublicKeyB64()}, id.Retired...)
}

// RotateSigningKey makes a new signing key; the old public key stays trusted
// (in Retired) until DropRetiredKeys is called after all stations have synced.
func (id *Identity) RotateSigningKey(ctx context.Context, adminID string) error {
	ns, err := pki.NewSigner()
	if err != nil {
		return err
	}
	retired := append([]string{id.Signer.PublicKeyB64()}, id.Retired...)
	err = id.st.WithTx(ctx, func(t *store.Tx) error {
		if err := t.SetSecret(secretSignKey, ns.Encode()); err != nil {
			return err
		}
		if err := t.SetSecret(secretOldSigns, strings.Join(retired, "\n")); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, adminID, "pki.sign_key_rotated", "", map[string]string{"old": id.Signer.KeyID, "new": ns.KeyID}, "")
		return err
	})
	if err == nil {
		id.Signer, id.Retired = ns, retired
	}
	return err
}

// DropRetiredKeys stops trusting old signing keys.
func (id *Identity) DropRetiredKeys(ctx context.Context, adminID string) error {
	err := id.st.WithTx(ctx, func(t *store.Tx) error {
		if err := t.SetSecret(secretOldSigns, ""); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, adminID, "pki.retired_keys_dropped", "", nil, "")
		return err
	})
	if err == nil {
		id.Retired = nil
	}
	return err
}

// ServerCert issues a fresh server TLS certificate (kept in memory; reissued each start).
func (id *Identity) ServerCert(hosts []string) (tls.Certificate, error) {
	return id.CA.IssueServer(id.st.Now(), hosts)
}

// TokenTTL is how long an enrollment token is valid.
const TokenTTL = 24 * time.Hour

func newToken() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// base32 without padding, grouped for typing at the station: XXXX-XXXX-...
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
	var g []string
	for i := 0; i < len(s); i += 4 {
		g = append(g, s[i:min(i+4, len(s))])
	}
	return strings.Join(g, "-"), nil
}

func normToken(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s)))
}

// NewEnrollmentToken creates a one-time token for stationID (creating the station if needed).
func (id *Identity) NewEnrollmentToken(ctx context.Context, stationID string, adminID *int64, sourceIP string) (string, error) {
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	err = id.st.WithTx(ctx, func(t *store.Tx) error {
		if _, err := t.StationByID(stationID); errors.Is(err, store.ErrNotFound) {
			if err := t.CreateStation(stationID, stationID, ""); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if err := t.AddEnrollmentToken(stationID, normToken(tok), adminID, t.Now()+int64(TokenTTL/time.Second)); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, adminIDStr(adminID), "station.enroll_token", "station:"+stationID, nil, sourceIP)
		return err
	})
	return tok, err
}

// Enrollment is what the station receives.
type Enrollment struct {
	StationID   string   `json:"station_id"`
	CertPEM     string   `json:"cert_pem"`
	CAPEM       string   `json:"ca_pem"`
	SigningKeys []string `json:"signing_keys"`
}

// Enroll consumes a token and signs the station's CSR (FR-I2, FR-I3).
// wantStation is what the installer was told; it must match the token.
//
// token is either a one-time token bound to a station, or an install key (one
// key, many stations: the installer sends the station ID it was given, and the
// station is created on the spot with displayName).
func (id *Identity) Enroll(ctx context.Context, token, wantStation, displayName string, csrPEM []byte, sourceIP string) (Enrollment, error) {
	var out Enrollment
	err := id.st.WithTx(ctx, func(t *store.Tx) error {
		sid, err := t.ConsumeEnrollmentToken(normToken(token))
		if errors.Is(err, store.ErrBadToken) {
			// not a one-time token: maybe an install key
			if !store.ValidStationID(wantStation) {
				return store.ErrBadToken
			}
			keyID, kerr := t.UseInstallKey(normToken(token))
			if kerr != nil {
				return kerr
			}
			sid = wantStation
			st, serr := t.StationByID(sid)
			switch {
			case errors.Is(serr, store.ErrNotFound):
				if displayName == "" {
					displayName = sid
				}
				if err := t.CreateStation(sid, displayName, ""); err != nil {
					return err
				}
			case serr != nil:
				return serr
			case st.CertFingerprint != "":
				// reinstall of an existing station: the old certificate stops working now
				if err := t.AddSecurityEvent(sid, "station_reenrolled", "warning", fmt.Sprintf(`{"install_key":%d}`, keyID)); err != nil {
					return err
				}
			}
			err = nil
		}
		if err != nil {
			return err
		}
		if wantStation != "" && wantStation != sid {
			return fmt.Errorf("token is for station %q: %w", sid, store.ErrBadToken)
		}
		iss, err := id.CA.SignStationCSR(time.Unix(t.Now(), 0), csrPEM, sid)
		if err != nil {
			return err
		}
		if err := t.SetStationCert(sid, iss.Serial, iss.Fingerprint, iss.NotAfter.Unix()); err != nil {
			return err
		}
		if _, err := t.Audit(store.ActorStation, sid, "station.enrolled", "station:"+sid,
			map[string]string{"serial": iss.Serial, "fingerprint": iss.Fingerprint}, sourceIP); err != nil {
			return err
		}
		out = Enrollment{StationID: sid, CertPEM: string(iss.PEM), CAPEM: string(id.CA.CertPEM()), SigningKeys: id.TrustedSigningKeys()}
		return nil
	})
	if err != nil {
		// record failures outside the rolled-back transaction
		id.st.WithTx(ctx, func(t *store.Tx) error {
			_, e := t.Audit(store.ActorSystem, "", "station.enroll_failed", "station:"+wantStation, map[string]string{"error": err.Error()}, sourceIP)
			return e
		})
	}
	return out, err
}

// NewInstallKey creates a key for installing many stations (expires, use-limited).
func (id *Identity) NewInstallKey(ctx context.Context, label string, ttl time.Duration, maxUses int64, adminID *int64, sourceIP string) (string, error) {
	key, err := newToken()
	if err != nil {
		return "", err
	}
	err = id.st.WithTx(ctx, func(t *store.Tx) error {
		kid, err := t.AddInstallKey(normToken(key), label, t.Now()+int64(ttl/time.Second), maxUses, adminID)
		if err != nil {
			return err
		}
		_, err = t.Audit(store.ActorAdmin, adminIDStr(adminID), "install_key.create", fmt.Sprintf("install_key:%d", kid),
			map[string]any{"label": label, "max_uses": maxUses, "days": int(ttl / (24 * time.Hour))}, sourceIP)
		return err
	})
	return key, err
}

// Renew issues a new certificate to an already authenticated station.
func (id *Identity) Renew(ctx context.Context, stationID string, csrPEM []byte, sourceIP string) (Enrollment, error) {
	var out Enrollment
	err := id.st.WithTx(ctx, func(t *store.Tx) error {
		iss, err := id.CA.SignStationCSR(time.Unix(t.Now(), 0), csrPEM, stationID)
		if err != nil {
			return err
		}
		if err := t.SetStationCert(stationID, iss.Serial, iss.Fingerprint, iss.NotAfter.Unix()); err != nil {
			return err
		}
		if _, err := t.Audit(store.ActorStation, stationID, "station.cert_renewed", "station:"+stationID,
			map[string]string{"serial": iss.Serial}, sourceIP); err != nil {
			return err
		}
		out = Enrollment{StationID: stationID, CertPEM: string(iss.PEM), CAPEM: string(id.CA.CertPEM()), SigningKeys: id.TrustedSigningKeys()}
		return nil
	})
	return out, err
}

// Revoke revokes a station's certificate now.
func (id *Identity) Revoke(ctx context.Context, stationID, adminID, sourceIP string) error {
	return id.st.WithTx(ctx, func(t *store.Tx) error {
		if err := t.RevokeStation(stationID); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, adminID, "station.revoked", "station:"+stationID, nil, sourceIP)
		return err
	})
}

var ErrRevoked = errors.New("station certificate revoked or replaced")

// Authenticate checks a TLS peer: CA-verified, ClientAuth, and the exact
// certificate currently on record for a non-revoked station. Only the newest
// certificate is valid, so an old one stops working the moment it is replaced.
func (id *Identity) Authenticate(ctx context.Context, cs *tls.ConnectionState) (string, error) {
	sid, fp, err := pki.StationFromConn(cs)
	if err != nil {
		return "", err
	}
	err = id.st.WithTx(ctx, func(t *store.Tx) error {
		s, err := t.StationByID(sid)
		if err != nil {
			return err
		}
		if s.Revoked || s.CertFingerprint == "" || s.CertFingerprint != fp {
			return ErrRevoked
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return sid, nil
}

func adminIDStr(p *int64) string {
	if p == nil {
		return ""
	}
	return fmt.Sprint(*p)
}
