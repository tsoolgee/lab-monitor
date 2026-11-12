package store

import (
	"net/url"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"lab-monitor/internal/protocol"
	"sort"
	"strconv"
	"strings"
)

// Feature switches: every feature can be turned on/off from the admin panel
// (decision 8 in PLAN-v2.md). Unknown names are rejected so a typo can't
// silently create a switch nobody reads.
const (
	FeatTimeBilling      = "time_billing"        // charge remaining_time_sec while in a session
	FeatCreditBilling    = "credit_billing"      // charge credit_agorot per minute
	FeatQuotas           = "quotas"              // daily/weekly/monthly/total quotas
	FeatLobby            = "lobby"               // personal area between login and entering
	FeatLobbyCountsTime  = "lobby_counts_time"   // time in the personal area is billable
	FeatScreenshots      = "screenshots"         // periodic screenshots
	FeatProxy            = "proxy"               // local whitelist proxy (off = no web at all, never open)
	FeatRemoteControl    = "remote_control"      // built-in remote view/control
	FeatAppControl       = "app_control"         // process allow-list enforcement
	FeatOfflineGrace     = "offline_grace"       // open sessions may continue offline until local balance ends
	FeatStationIDOnLock  = "station_id_on_lock"  // show the station ID on the lock screen
	FeatAdmin2FA         = "admin_2fa"           // require TOTP for admins
	FeatUserLoginLockout = "user_login_lockout"  // lock a user after repeated bad passwords
	FeatAutoLockOnTamper = "auto_lock_on_tamper" // a failed integrity check locks the station (FR-T4)
	FeatRemoteScripts    = "remote_scripts"      // admins may run PowerShell on stations (off by default)
	FeatOfficeMacros     = "office_macros"       // macros in Word / Excel... for the kiosk user (a policy can set it per station / group / user)
	FeatPreventLaunch    = "prevent_launch"      // Windows refuses programs outside Windows / Program Files / the catalog, for the kiosk user only (off by default)
	FeatAlerts           = "alerts"              // send alerts by e-mail / webhook
	FeatAutoUpdate       = "auto_update"         // server pulls new releases; the stations update by themselves (each may differ, see autoupdate.go)
	FeatServerAutoUpdate = "server_auto_update"  // the server installs a downloaded version on itself when quiet
)

// DefaultFeatures are the values used until an admin changes them.
var DefaultFeatures = map[string]bool{
	FeatTimeBilling:      true,
	FeatCreditBilling:    false,
	FeatQuotas:           true,
	FeatLobby:            true,
	FeatLobbyCountsTime:  false,
	FeatScreenshots:      true,
	FeatProxy:            true,
	FeatRemoteControl:    true,
	FeatAppControl:       true,
	FeatOfflineGrace:     true,
	FeatStationIDOnLock:  true,
	FeatAdmin2FA:         true,
	FeatUserLoginLockout: true,
	FeatAutoLockOnTamper: false, // the station locks only when the admin locks it; failed checks still alert
	FeatAutoUpdate:       true,
	FeatServerAutoUpdate: true,
	FeatRemoteScripts:    false,
	FeatPreventLaunch:    false,
	FeatOfficeMacros:     true, // as before; turn off for everyone or per policy
	FeatAlerts:           true,
}

// Numeric settings with defaults.
const (
	SetPricePerMinuteAgorot = "price_per_minute_agorot"
	SetHeartbeatSec         = "heartbeat_sec"
	SetDegradedAfterSec     = "degraded_after_sec"  // no heartbeat for this long = Degraded (FR-T3)
	SetOfflineAfterSec      = "offline_after_sec"   // no heartbeat for this long = Offline
	SetSessionGraceSec      = "session_grace_sec"   // extra billable seconds after the last heartbeat when a station drops (FR-ACC2)
	SetNetLossRebootSec     = "net_loss_reboot_sec" // station reboots after this long without the server (0 = never)
	SetBackupDir            = "backup_dir"          // "" = <data>\backups (another drive is better)
	SetBackupHour           = "backup_hour"         // 0-23, -1 = off
	SetBackupKeepDays       = "backup_keep_days"
	SetAlertEmailTo         = "alert_email_to" // comma-separated
	SetSMTPHost             = "smtp_host"
	SetSMTPPort             = "smtp_port"
	SetSMTPUser             = "smtp_user"
	SetSMTPFrom             = "smtp_from"
	SetAlertWebhook         = "alert_webhook" // POST {"subject","text"} — e.g. to a worker that rings a phone line
	SetDiskLowMB            = "disk_low_mb"
	SetBackupOffsiteDir     = "backup_offsite_dir" // e.g. a Google Drive for Desktop folder; "" = off. Copies are encrypted
	SetLobbyMaxSec          = "lobby_max_sec"      // personal-area limit for everyone (0 = none); users may override
	// defaults for everyone; groups and users may override (0 = none)
	SetDefaultQuotaDaily    = "default_quota_daily_sec"
	SetDefaultQuotaWeekly   = "default_quota_weekly_sec"
	SetDefaultQuotaMonthly  = "default_quota_monthly_sec"
	SetDefaultQuotaTotal    = "default_quota_total_sec"
	SetMaxDebtAgorot        = "max_debt_agorot"         // how far below 0 the credit may go (0 = never)
	SetOpenHours            = "open_hours"              // "" = any time, else JSON windows (protocol.ParseHours)
	SetPanelPublicURL       = "panel_public_url"        // the panel from outside (tunnel), shown in the stations' tray menu
	SetLoginTitle           = "login_title"             // the title of the stations' login screen
	SetBarMode              = "bar_mode"                // the session bar: top (dragged along the top) | free (anywhere) | fixed
	SetExplorerConfig       = "explorer_config"         // settings of the kiosk file browser (JSON, its config.json)
	SetPrintPageAgorot      = "print_page_agorot"       // price of a printed page (0 = printing is free)
	SetPrintColorPageAgorot = "print_color_page_agorot" // price of a color page (0 = like black & white)
	SetConcurrentPolicy     = "concurrent_policy"       // ask | reject | takeover: login while already logged in elsewhere (FR-ACC3)
	SetPolicyValiditySec    = "policy_validity_sec"     // valid_until of signed policies
	SetUserMaxFails         = "user_max_fails"
	SetUserLockSec          = "user_lock_sec"
	SetScreenshotEverySec   = "screenshot_every_sec"
	SetRetainScreenshotDays = "retain_screenshots_days"
	SetRetainLogsDays       = "retain_logs_days"
	SetWeekStartsOn         = "week_starts_on" // 0 = Sunday
	SetTimezone             = "timezone"       // IANA name, used for daily/weekly/monthly quota windows
)

var DefaultSettings = map[string]string{
	SetPricePerMinuteAgorot: "0",
	SetHeartbeatSec:         "5",
	SetDegradedAfterSec:     "15",
	SetOfflineAfterSec:      "30",
	SetSessionGraceSec:      "0",
	SetLobbyMaxSec:          "0",
	SetDefaultQuotaDaily:    "0",
	SetDefaultQuotaWeekly:   "0",
	SetDefaultQuotaMonthly:  "0",
	SetDefaultQuotaTotal:    "0",
	SetMaxDebtAgorot:        "0",
	SetOpenHours:            "",
	SetPanelPublicURL:       "",
	SetBarMode:              "free",
	SetLoginTitle:           "חדר מחשבים — כניסה",
	SetExplorerConfig:       "",
	SetPrintPageAgorot:      "0",
	SetPrintColorPageAgorot: "0",
	SetBackupDir:            "",
	SetBackupHour:           "3",
	SetBackupKeepDays:       "14",
	SetBackupOffsiteDir:     "",
	SetAlertEmailTo:         "",
	SetSMTPHost:             "",
	SetSMTPPort:             "587",
	SetSMTPUser:             "",
	SetSMTPFrom:             "",
	SetAlertWebhook:         "",
	SetDiskLowMB:            "2048",
	SetNetLossRebootSec:     "180",
	SetConcurrentPolicy:     "ask",
	SetPolicyValiditySec:    "86400",
	SetUserMaxFails:         "5",
	SetUserLockSec:          "300",
	SetScreenshotEverySec:   "10",
	SetRetainScreenshotDays: "30",
	SetRetainLogsDays:       "180",
	SetWeekStartsOn:         "0",
	SetTimezone:             "Asia/Jerusalem",
}

var ErrUnknownSetting = errors.New("unknown setting")

const featPrefix = "feature."

func (t *Tx) getRaw(key string) (string, bool, error) {
	var v string
	err := t.queryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

func (t *Tx) setRaw(key, val string) error {
	_, err := t.exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, val)
	return err
}

// Feature reports whether a switch is on.
func (t *Tx) Feature(name string) (bool, error) {
	def, ok := DefaultFeatures[name]
	if !ok {
		return false, fmt.Errorf("%w: feature %q", ErrUnknownSetting, name)
	}
	v, found, err := t.getRaw(featPrefix + name)
	if err != nil || !found {
		return def, err
	}
	return v == "1", nil
}

// SetFeature turns a switch on/off.
func (t *Tx) SetFeature(name string, on bool) error {
	if _, ok := DefaultFeatures[name]; !ok {
		return fmt.Errorf("%w: feature %q", ErrUnknownSetting, name)
	}
	return t.setRaw(featPrefix+name, strconv.Itoa(boolInt(on)))
}

// Features returns every switch with its current value.
func (t *Tx) Features() (map[string]bool, error) {
	out := make(map[string]bool, len(DefaultFeatures))
	for k, v := range DefaultFeatures {
		out[k] = v
	}
	rows, err := t.query(`SELECT key, value FROM settings WHERE key LIKE 'feature.%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		name := k[len(featPrefix):]
		if _, ok := out[name]; ok {
			out[name] = v == "1"
		}
	}
	return out, rows.Err()
}

// FeatureNames lists the switches in a stable order (for the admin panel).
func FeatureNames() []string {
	n := make([]string, 0, len(DefaultFeatures))
	for k := range DefaultFeatures {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// Setting returns a named setting (or its default).
func (t *Tx) Setting(key string) (string, error) {
	def, ok := DefaultSettings[key]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrUnknownSetting, key)
	}
	v, found, err := t.getRaw(key)
	if err != nil || !found {
		return def, err
	}
	return v, nil
}

// SettingInt returns a numeric setting.
func (t *Tx) SettingInt(key string) (int64, error) {
	v, err := t.Setting(key)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

// SetSetting stores a named setting.
func (t *Tx) SetSetting(key, val string) error {
	def, ok := DefaultSettings[key]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownSetting, key)
	}
	if key == SetPanelPublicURL && val != "" {
		if u, err := url.Parse(val); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("setting %q: must start with https://", key)
		}
	}
	if key == SetLoginTitle && (strings.TrimSpace(val) == "" || len([]rune(val)) > 80) {
		return fmt.Errorf("setting %q: 1-80 characters", key)
	}
	if key == SetBarMode && val != "top" && val != "free" && val != "fixed" {
		return fmt.Errorf("setting %q: top, free or fixed", key)
	}
	if key == SetExplorerConfig && val != "" {
		var o map[string]any
		if err := json.Unmarshal([]byte(val), &o); err != nil {
			return fmt.Errorf("setting %q: not a JSON object", key)
		}
	}
	if key == SetOpenHours && val != "" {
		if _, _, err := protocol.ParseHours(val); err != nil {
			return fmt.Errorf("setting %q: %v", key, err)
		}
	}
	if _, err := strconv.ParseInt(def, 10, 64); err == nil {
		if _, err := strconv.ParseInt(val, 10, 64); err != nil {
			return fmt.Errorf("setting %q must be a number", key)
		}
	}
	return t.setRaw(key, val)
}

// Meta values: internal state shown in the panel (last backup...), not settings.
func (t *Tx) Meta(name string) (string, error) {
	v, _, err := t.getRaw("meta." + name)
	return v, err
}

// SetMeta stores a meta value.
func (t *Tx) SetMeta(name, val string) error { return t.setRaw("meta."+name, val) }

// Secret values (keys, CA) are kept in settings under "secret." and never shown in the panel.
func (t *Tx) Secret(name string) (string, bool, error) { return t.getRaw("secret." + name) }

// SetSecret stores a secret value.
func (t *Tx) SetSecret(name, val string) error { return t.setRaw("secret."+name, val) }
