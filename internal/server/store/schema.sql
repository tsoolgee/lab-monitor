-- Central server schema (spec section 4.2), SQLite.
-- Times are unix seconds. Money is integer agorot (1/100 ₪) to avoid float errors.

CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- user groups. Every limit here: NULL = the general default, -1 = none for this group
CREATE TABLE IF NOT EXISTS role_groups (
  id                INTEGER PRIMARY KEY,
  name              TEXT UNIQUE NOT NULL,
  default_policy_id INTEGER REFERENCES policies(id),
  quota_daily_sec   INTEGER,
  quota_weekly_sec  INTEGER,
  quota_monthly_sec INTEGER,
  quota_total_sec   INTEGER,
  max_debt_agorot   INTEGER,
  lobby_max_sec     INTEGER,
  hours_json        TEXT
);

CREATE TABLE IF NOT EXISTS users (
  id                      INTEGER PRIMARY KEY,
  national_id             TEXT UNIQUE NOT NULL,      -- ת.ז. (9 digits) = login name
  display_name            TEXT NOT NULL,
  password_hash           TEXT NOT NULL,             -- argon2id PHC string
  role_group_id           INTEGER REFERENCES role_groups(id),
  remaining_time_sec      INTEGER NOT NULL DEFAULT 0,
  credit_agorot           INTEGER NOT NULL DEFAULT 0,
  is_active               INTEGER NOT NULL DEFAULT 1,
  valid_from              INTEGER,
  valid_until             INTEGER,
  max_concurrent_sessions INTEGER NOT NULL DEFAULT 1,
  quota_daily_sec         INTEGER,                   -- NULL = no quota
  quota_weekly_sec        INTEGER,
  quota_monthly_sec       INTEGER,
  quota_total_sec         INTEGER,
  lobby_max_sec           INTEGER,                   -- NULL = global setting, 0 = no limit
  max_debt_agorot         INTEGER,                   -- how far below 0 the credit may go; NULL = group/general
  hours_json              TEXT,                      -- opening hours; NULL = group/general, "always" = any time
  failed_logins           INTEGER NOT NULL DEFAULT 0,
  locked_until            INTEGER,
  created_at              INTEGER NOT NULL,
  updated_at              INTEGER NOT NULL,
  kiosk_admin             INTEGER NOT NULL DEFAULT 0, -- may leave the kiosk at a station (offered at login)
  deleted_at              INTEGER,                   -- deleted in the panel: hidden, cannot log in; history keeps the name
  CHECK (remaining_time_sec >= 0)               -- credit may go below 0 down to the allowed debt
);

CREATE TABLE IF NOT EXISTS stations (
  station_id         TEXT PRIMARY KEY,
  display_name       TEXT NOT NULL DEFAULT '',
  group_name         TEXT NOT NULL DEFAULT '',
  mac                TEXT NOT NULL DEFAULT '',
  last_ip            TEXT NOT NULL DEFAULT '',
  reserved_ip        TEXT NOT NULL DEFAULT '',
  cert_serial        TEXT NOT NULL DEFAULT '',
  cert_fingerprint   TEXT NOT NULL DEFAULT '',
  cert_expires_at    INTEGER,
  revoked            INTEGER NOT NULL DEFAULT 0,
  status             TEXT NOT NULL DEFAULT 'Provisioning',
  last_heartbeat     INTEGER,
  last_seq           INTEGER NOT NULL DEFAULT 0,
  service_version    TEXT NOT NULL DEFAULT '',
  policy_version     INTEGER NOT NULL DEFAULT 0,
  current_session_id TEXT,
  integrity_json     TEXT NOT NULL DEFAULT '{}',
  metrics_json       TEXT NOT NULL DEFAULT '{}',
  maintenance_until  INTEGER,
  enrolled_at        INTEGER,
  notes              TEXT NOT NULL DEFAULT '',
  auto_update        TEXT NOT NULL DEFAULT ''  -- '' = like all the stations | on | off
);

CREATE TABLE IF NOT EXISTS sessions (
  session_id     TEXT PRIMARY KEY,
  user_id        INTEGER NOT NULL REFERENCES users(id),
  station_id     TEXT NOT NULL REFERENCES stations(station_id),
  state          TEXT NOT NULL,          -- lobby | active | closed
  started_at     INTEGER NOT NULL,       -- credentials accepted (personal area)
  entered_at     INTEGER,                -- user pressed "enter the computer"
  last_charge_at INTEGER,                -- last instant already charged
  last_seen_at   INTEGER NOT NULL,       -- last verified heartbeat for this session
  ended_at       INTEGER,
  end_reason     TEXT,                   -- logout|time_expired|closing_hours|admin_forced|station_offline|crash|policy_violation
  seconds_used   INTEGER NOT NULL DEFAULT 0,  -- billable seconds
  lobby_seconds  INTEGER NOT NULL DEFAULT 0,
  cost_agorot    INTEGER NOT NULL DEFAULT 0,
  offline_reported INTEGER NOT NULL DEFAULT 0   -- GRACE-mode usage report accepted (once)
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id, started_at);
CREATE INDEX IF NOT EXISTS sessions_open ON sessions(state) WHERE state <> 'closed';

-- append-only; balances are derived/verified from it (FR-ACC4)
CREATE TABLE IF NOT EXISTS ledger (
  id             INTEGER PRIMARY KEY,
  user_id        INTEGER NOT NULL REFERENCES users(id),
  session_id     TEXT,
  delta_time_sec INTEGER NOT NULL DEFAULT 0,
  delta_agorot   INTEGER NOT NULL DEFAULT 0,
  reason         TEXT NOT NULL,          -- topup|usage|refund|adjust
  admin_id       INTEGER,
  note           TEXT NOT NULL DEFAULT '',
  idem_key       TEXT UNIQUE,            -- idempotency for credit-changing calls (FR-A1)
  created_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ledger_user ON ledger(user_id, created_at);

-- billable seconds per charge tick; quota windows (day/week/month) sum this (works with billing off too)
CREATE TABLE IF NOT EXISTS usage_log (
  id         INTEGER PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id),
  session_id TEXT NOT NULL,
  ts         INTEGER NOT NULL,           -- end of the charged interval
  seconds    INTEGER NOT NULL CHECK (seconds > 0)
);
CREATE INDEX IF NOT EXISTS usage_user_ts ON usage_log(user_id, ts);

-- kiosk exit password (break-glass to the Windows desktop). scope '*' = all stations,
-- otherwise a station_id override. Only argon2id hashes are stored or sent.
CREATE TABLE IF NOT EXISTS exit_passwords (
  scope   TEXT PRIMARY KEY,
  hash    TEXT NOT NULL,
  set_at  INTEGER NOT NULL,
  set_by  TEXT NOT NULL,
  source  TEXT NOT NULL                  -- admin | station
);

-- approved programs: open to everyone (for_all) or opened per user (user_apps)
-- kind: app = shown in the user's programs menu; system = not shown, starts by
-- itself on the station (the desktop = explorer.exe, helpers). The same exe may be
-- both (explorer: the desktop as system, File Explorer as app).
CREATE TABLE IF NOT EXISTS app_catalog (
  id      INTEGER PRIMARY KEY,
  name    TEXT NOT NULL,
  path    TEXT NOT NULL,                 -- full path in a protected folder (never a bare name)
  sha256  TEXT NOT NULL DEFAULT '',      -- optional pin: path AND hash must match
  for_all INTEGER NOT NULL DEFAULT 0,
  kind    TEXT NOT NULL DEFAULT 'app',
  UNIQUE (path, kind)
);
CREATE TABLE IF NOT EXISTS user_apps (
  user_id    INTEGER NOT NULL REFERENCES users(id),
  app_id     INTEGER NOT NULL REFERENCES app_catalog(id),
  expires_at INTEGER,                      -- NULL = permanent; else the grant ends then
  PRIMARY KEY (user_id, app_id)
);
-- programs opened for a whole user group
CREATE TABLE IF NOT EXISTS group_apps (
  group_id INTEGER NOT NULL REFERENCES role_groups(id),
  app_id   INTEGER NOT NULL REFERENCES app_catalog(id),
  PRIMARY KEY (group_id, app_id)
);

-- allowed websites: open to everyone (for_all) or per user (user_sites)
CREATE TABLE IF NOT EXISTS site_catalog (
  id      INTEGER PRIMARY KEY,
  domain  TEXT UNIQUE NOT NULL,          -- also allows its subdomains
  note    TEXT NOT NULL DEFAULT '',
  for_all INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS user_sites (
  user_id INTEGER NOT NULL REFERENCES users(id),
  site_id INTEGER NOT NULL REFERENCES site_catalog(id),
  PRIMARY KEY (user_id, site_id)
);
CREATE TABLE IF NOT EXISTS group_sites (
  group_id INTEGER NOT NULL REFERENCES role_groups(id),
  site_id  INTEGER NOT NULL REFERENCES site_catalog(id),
  PRIMARY KEY (group_id, site_id)
);

CREATE TABLE IF NOT EXISTS policies (
  id          INTEGER PRIMARY KEY,
  name        TEXT UNIQUE NOT NULL,
  version     INTEGER NOT NULL DEFAULT 1,
  body_json   TEXT NOT NULL,             -- enforce_block, apps, allow_urls, block_urls, limits, schedule
  updated_by  INTEGER,
  updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_history (
  id         INTEGER PRIMARY KEY,
  policy_id  INTEGER NOT NULL,
  version    INTEGER NOT NULL,
  body_json  TEXT NOT NULL,
  updated_by INTEGER,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_assignments (
  id          INTEGER PRIMARY KEY,
  target_type TEXT NOT NULL,             -- global|group|user|station|station_group
  target_id   TEXT NOT NULL,
  policy_id   INTEGER NOT NULL REFERENCES policies(id),
  priority    INTEGER NOT NULL DEFAULT 0,
  UNIQUE (target_type, target_id, policy_id)
);

CREATE TABLE IF NOT EXISTS station_policy_versions (
  station_id TEXT PRIMARY KEY,
  version    INTEGER NOT NULL            -- monotonic counter of signed policies sent to the station
);

CREATE TABLE IF NOT EXISTS commands (
  command_id TEXT PRIMARY KEY,
  station_id TEXT NOT NULL,
  type       TEXT NOT NULL,
  params     TEXT NOT NULL DEFAULT '{}',
  issued_by  TEXT NOT NULL,
  issued_at  INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  status     TEXT NOT NULL DEFAULT 'queued', -- queued|sent|ack|running|success|failed|expired
  result     TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS commands_pending ON commands(station_id, status);

CREATE TABLE IF NOT EXISTS admins (
  id             INTEGER PRIMARY KEY,
  username       TEXT UNIQUE NOT NULL,
  password_hash  TEXT NOT NULL,
  totp_secret    TEXT NOT NULL DEFAULT '',   -- base32; empty until enrolled
  totp_confirmed INTEGER NOT NULL DEFAULT 0,
  totp_last_step INTEGER NOT NULL DEFAULT 0,  -- last accepted TOTP time step (no code reuse)
  role           TEXT NOT NULL,              -- SuperAdmin|Operator|Support|ReadOnly
  allowed_ips    TEXT NOT NULL DEFAULT '',   -- comma separated CIDRs; empty = any admin IP
  failed_logins  INTEGER NOT NULL DEFAULT 0,
  locked_until   INTEGER,
  last_login     INTEGER,
  disabled       INTEGER NOT NULL DEFAULT 0,
  totp_off       INTEGER NOT NULL DEFAULT 0, -- the admin turned two-step login off for their own account
  created_at     INTEGER NOT NULL,
  display_name   TEXT NOT NULL DEFAULT '',   -- what station users see (e.g. "מנהל 1"); the username stays in the panel
  profile_json   TEXT NOT NULL DEFAULT '{}'  -- the admin's details and who may see each one
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  admin_id   INTEGER NOT NULL REFERENCES admins(id),
  csrf       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_used  INTEGER NOT NULL DEFAULT 0,
  source_ip  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS remote_sessions (
  id         TEXT PRIMARY KEY,
  admin_id   INTEGER NOT NULL,
  station_id TEXT NOT NULL,
  level      TEXT NOT NULL,                  -- view|control
  started_at INTEGER NOT NULL,
  ended_at   INTEGER
);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
  token_hash TEXT PRIMARY KEY,
  station_id TEXT NOT NULL,
  created_by INTEGER,
  expires_at INTEGER NOT NULL,
  used_at    INTEGER
);

-- install keys: one key for many station installs (expires, use limit, revocable)
CREATE TABLE IF NOT EXISTS install_keys (
  id         INTEGER PRIMARY KEY,
  key_hash   TEXT UNIQUE NOT NULL,
  label      TEXT NOT NULL DEFAULT '',
  created_by INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  max_uses   INTEGER NOT NULL,
  uses       INTEGER NOT NULL DEFAULT 0,
  revoked    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS proxy_logs (
  id         INTEGER PRIMARY KEY,
  station_id TEXT NOT NULL,
  user_id    INTEGER,
  ts         INTEGER NOT NULL,
  dest       TEXT NOT NULL,
  decision   TEXT NOT NULL,
  bytes      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS app_events (
  id         INTEGER PRIMARY KEY,
  station_id TEXT NOT NULL,
  user_id    INTEGER,
  ts         INTEGER NOT NULL,
  app_name   TEXT NOT NULL,
  path       TEXT NOT NULL,
  decision   TEXT NOT NULL,
  reason     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
  id         INTEGER PRIMARY KEY,
  station_id TEXT NOT NULL,
  ts         INTEGER NOT NULL,
  kind       TEXT NOT NULL,
  severity   TEXT NOT NULL,                  -- info|warning|critical
  details    TEXT NOT NULL DEFAULT '{}',
  acked      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS screenshots (
  id         INTEGER PRIMARY KEY,
  station_id TEXT NOT NULL,
  user_id    INTEGER,
  ts         INTEGER NOT NULL,
  file       TEXT NOT NULL,                  -- relative to the data dir
  bytes      INTEGER NOT NULL
);

-- append-only + hash-chained (SEC-V6)
CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY,
  ts         INTEGER NOT NULL,
  actor_type TEXT NOT NULL,                  -- admin|station|system|user
  actor_id   TEXT NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT NOT NULL,
  details    TEXT NOT NULL,
  source_ip  TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON ledger
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON ledger
BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;

-- chat with a station: admin messages + the user's replies from the kiosk screen
CREATE TABLE IF NOT EXISTS chat_messages (
  id         INTEGER PRIMARY KEY,
  station_id TEXT NOT NULL,
  ts         INTEGER NOT NULL,
  from_admin INTEGER NOT NULL,
  author     TEXT NOT NULL DEFAULT '',
  text       TEXT NOT NULL,
  user_id    INTEGER                        -- the user the conversation is with (NULL = only a station)
);
CREATE INDEX IF NOT EXISTS chat_station ON chat_messages(station_id, id);

CREATE INDEX IF NOT EXISTS proxy_logs_ts ON proxy_logs(ts);
