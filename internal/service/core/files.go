// Package core is the station service's brain (task T-10): enrollment, the
// persistent link to the server, the signed-policy cache with valid_until and
// LOCK/GRACE, the authoritative session timer, signed command handling and
// the kiosk exit password. OS enforcement (firewall, processes, Shell) plugs in
// through the Actions and IntegrityFunc hooks (T-11, T-12).
package core

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"lab-monitor/internal/service/secure"
)

// Config is the station's non-secret configuration (config.json).
type Config struct {
	StationID  string `json:"station_id"`
	Server     string `json:"server"`      // host:port
	ServerName string `json:"server_name"` // name/IP in the server certificate (default: host of Server)
	KioskUser  string `json:"kiosk_user"`  // local Windows account the kiosk runs as (firewall/proxy apply to it)
	ProxyPort  int    `json:"proxy_port"`  // local allow-list proxy port (default 3128)
	// Debug: a test station on the developer's own PC (server on the same PC).
	// Only the kiosk user is locked down; nothing machine-wide: no autologon, no
	// hidden "switch user", no boot/recovery/accessibility hardening, no
	// reboot when the server is unreachable.
	Debug bool `json:"debug,omitempty"`
}

// Files lays out the station's data folder (ProgramData\TSOOL GEE\KioskService).
type Files struct{ Dir string }

func (f Files) path(n string) string { return filepath.Join(f.Dir, n) }

func (f Files) LoadConfig() (Config, error) {
	var c Config
	b, err := os.ReadFile(f.path("config.json"))
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	return c, err
}

func (f Files) SaveConfig(c Config) error { return f.writeJSON("config.json", c) }

func (f Files) writeJSON(name string, v any) error {
	// no indentation: re-indenting would rewrite signed payloads (json.RawMessage) and break their signatures
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return f.writeAtomic(name, b)
}

func (f Files) readJSON(name string, v any) error {
	b, err := os.ReadFile(f.path(name))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeAtomic writes via a temp file + rename so a power cut never leaves half a file.
func (f Files) writeAtomic(name string, b []byte) error {
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	tmp := f.path(name + ".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path(name))
}

// SaveIdentity stores the CA, certificate and (DPAPI-protected) private key.
func (f Files) SaveIdentity(caPEM, certPEM, keyPEM []byte, signingKeys []string) error {
	enc, err := secure.Protect(keyPEM)
	if err != nil {
		return fmt.Errorf("protect key: %w", err)
	}
	for name, b := range map[string][]byte{"ca.pem": caPEM, "cert.pem": certPEM, "key.bin": enc} {
		if err := f.writeAtomic(name, b); err != nil {
			return err
		}
	}
	return f.SaveSigningKeys(signingKeys)
}

// SaveSigningKeys stores the trusted server signing keys.
func (f Files) SaveSigningKeys(keys []string) error { return f.writeJSON("signing_keys.json", keys) }

// LoadIdentity returns the TLS client certificate, the CA PEM and the signing keys.
func (f Files) LoadIdentity() (tls.Certificate, []byte, []string, error) {
	ca, err := os.ReadFile(f.path("ca.pem"))
	if err != nil {
		return tls.Certificate{}, nil, nil, errors.New("not enrolled (ca.pem missing)")
	}
	certPEM, err := os.ReadFile(f.path("cert.pem"))
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	enc, err := os.ReadFile(f.path("key.bin"))
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	keyPEM, err := secure.Unprotect(enc)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("unprotect key: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	var keys []string
	if err := f.readJSON("signing_keys.json", &keys); err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	return cert, ca, keys, nil
}
