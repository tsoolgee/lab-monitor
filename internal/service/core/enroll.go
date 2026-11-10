package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"lab-monitor/internal/pki"
)

// FetchCA downloads the server's CA certificate and checks its SHA-256
// fingerprint (shown in the admin panel) before trusting it. This is the only
// moment the station talks to the server without verifying TLS.
func FetchCA(ctx context.Context, server, wantFingerprint string) ([]byte, error) {
	want := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(wantFingerprint))
	if len(want) < 16 {
		return nil, errors.New("CA fingerprint is required")
	}
	cl := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}}}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+server+"/ca.pem", nil)
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("server did not return a certificate")
	}
	got := sha256.Sum256(blk.Bytes)
	if !strings.HasPrefix(hex.EncodeToString(got[:]), want) {
		return nil, fmt.Errorf("CA fingerprint mismatch: got %s", hex.EncodeToString(got[:]))
	}
	if c, err := x509.ParseCertificate(blk.Bytes); err != nil || !c.IsCA {
		return nil, errors.New("not a CA certificate")
	}
	return b, nil
}

type enrollReq struct {
	Token       string `json:"token"`
	StationID   string `json:"station_id"`
	DisplayName string `json:"display_name,omitempty"`
	CSRPEM      string `json:"csr_pem"`
}

type enrollment struct {
	StationID   string   `json:"station_id"`
	CertPEM     string   `json:"cert_pem"`
	CAPEM       string   `json:"ca_pem"`
	SigningKeys []string `json:"signing_keys"`
}

// Enroll registers this station with a one-time token (FR-I2) and saves the identity.
func Enroll(ctx context.Context, files Files, cfg Config, caPEM []byte, token string) error {
	return EnrollNamed(ctx, files, cfg, caPEM, token, "")
}

// EnrollNamed is Enroll with a display name (used with install keys: the
// server creates the station as "עמדה N").
func EnrollNamed(ctx context.Context, files Files, cfg Config, caPEM []byte, token, displayName string) error {
	keyPEM, csrPEM, err := pki.NewStationKey(cfg.StationID)
	if err != nil {
		return err
	}
	tlsCfg, err := pki.StationTLS(caPEM, nil, cfg.serverName())
	if err != nil {
		return err
	}
	cl := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, n, cfg.Server)
		}}}
	body, _ := json.Marshal(enrollReq{Token: token, StationID: cfg.StationID, DisplayName: displayName, CSRPEM: string(csrPEM)})
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+cfg.serverName()+"/api/v1/enroll", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var e struct {
			Code string `json:"code"`
		}
		json.NewDecoder(resp.Body).Decode(&e)
		return fmt.Errorf("enrollment refused: %s", e.Code)
	}
	var e enrollment
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&e); err != nil {
		return err
	}
	if e.StationID != cfg.StationID {
		return fmt.Errorf("server enrolled us as %q", e.StationID)
	}
	if err := files.SaveIdentity(caPEM, []byte(e.CertPEM), keyPEM, e.SigningKeys); err != nil {
		return err
	}
	return files.SaveConfig(cfg)
}

func (c Config) serverName() string {
	if c.ServerName != "" {
		return c.ServerName
	}
	h, _, err := net.SplitHostPort(c.Server)
	if err != nil {
		return c.Server
	}
	return h
}
