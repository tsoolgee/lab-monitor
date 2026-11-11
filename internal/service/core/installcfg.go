package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"time"
)

// InstallConfig is kiosk-station.json, downloaded from the admin panel
// (stations tab -> "קובץ הגדרות להתקנה") and placed next to the station installer.
type InstallConfig struct {
	Server        string `json:"server"`
	CAFingerprint string `json:"ca_fingerprint"`
	InstallKey    string `json:"install_key"`
	StationPrefix string `json:"station_prefix"`
	KioskUser     string `json:"kiosk_user"`
	StaticIP      struct {
		Enabled bool   `json:"enabled"`
		First   string `json:"first"`
	} `json:"static_ip"`
	ExpiresAt int64 `json:"expires_at"`
	Debug     bool  `json:"debug,omitempty"` // see Config.Debug
}

var prefixRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,24}$`)

// LoadInstallConfig reads and checks kiosk-station.json.
func LoadInstallConfig(path string) (InstallConfig, error) {
	var c InstallConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("kiosk-station.json: %w", err)
	}
	if _, _, err := net.SplitHostPort(c.Server); err != nil || c.CAFingerprint == "" || c.InstallKey == "" {
		return c, errors.New("kiosk-station.json is incomplete")
	}
	if c.StationPrefix == "" {
		c.StationPrefix = "PC-"
	}
	if !prefixRe.MatchString(c.StationPrefix) {
		return c, errors.New("bad station prefix")
	}
	if c.KioskUser == "" {
		c.KioskUser = "kiosk"
	}
	if c.ExpiresAt > 0 && time.Now().Unix() > c.ExpiresAt {
		return c, errors.New("the install key in kiosk-station.json has expired: download a new file from the admin panel")
	}
	return c, nil
}

// StationID builds the ID for station number n (PC-05), and its display name.
func (c InstallConfig) StationID(n int) (id, display string, err error) {
	if n < 1 || n > 999 {
		return "", "", errors.New("station number must be 1-999")
	}
	return fmt.Sprintf("%s%02d", c.StationPrefix, n), fmt.Sprintf("עמדה %d", n), nil
}

// IPFor returns the static IPv4 of station n (First + n-1), or "" when off.
func (c InstallConfig) IPFor(n int) (string, error) {
	if !c.StaticIP.Enabled {
		return "", nil
	}
	ip := net.ParseIP(c.StaticIP.First).To4()
	if ip == nil {
		return "", errors.New("bad first IP")
	}
	last := int(ip[3]) + n - 1
	if last < 1 || last > 254 {
		return "", fmt.Errorf("station %d is outside the subnet (first IP %s)", n, c.StaticIP.First)
	}
	out := net.IPv4(ip[0], ip[1], ip[2], byte(last))
	return out.String(), nil
}

// InstallWithConfig enrolls this PC as station n using an install key.
func InstallWithConfig(ctx context.Context, files Files, c InstallConfig, n int) (string, error) {
	id, display, err := c.StationID(n)
	if err != nil {
		return "", err
	}
	ca, err := FetchCA(ctx, c.Server, c.CAFingerprint)
	if err != nil {
		return "", err
	}
	cfg := Config{StationID: id, Server: c.Server, KioskUser: c.KioskUser, Debug: c.Debug}
	return id, EnrollNamed(ctx, files, cfg, ca, c.InstallKey, display)
}
