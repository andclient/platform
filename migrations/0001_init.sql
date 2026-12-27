-- Initial schema for the andclient platform database.

CREATE TABLE IF NOT EXISTS packages (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('driver', 'extension', 'theme', 'keymap', 'language', 'mcp-pack')),
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  author TEXT NOT NULL,
  repo_url TEXT NOT NULL,
  homepage TEXT NOT NULL DEFAULT '',
  license TEXT NOT NULL DEFAULT 'MIT OR Apache-2.0',
  latest_version TEXT NOT NULL,
  categories_json TEXT NOT NULL DEFAULT '[]',
  capabilities_json TEXT NOT NULL DEFAULT '[]',
  icon_svg TEXT NOT NULL DEFAULT '',
  downloads INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0,
  featured INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_packages_kind ON packages(kind);
CREATE INDEX IF NOT EXISTS idx_packages_downloads ON packages(downloads DESC);

CREATE TABLE IF NOT EXISTS package_releases (
  id TEXT PRIMARY KEY,
  package_id TEXT NOT NULL,
  version TEXT NOT NULL,
  min_app_version TEXT NOT NULL DEFAULT '0.1.0',
  changelog TEXT NOT NULL DEFAULT '',
  assets_json TEXT NOT NULL DEFAULT '{}',
  checksums_json TEXT NOT NULL DEFAULT '{}',
  manifest_json TEXT NOT NULL DEFAULT '{}',
  pr_number INTEGER,
  commit_sha TEXT,
  published_by TEXT NOT NULL DEFAULT 'registry',
  published_at TEXT NOT NULL,
  UNIQUE(package_id, version),
  FOREIGN KEY (package_id) REFERENCES packages(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_package_releases_pkg ON package_releases(package_id, published_at DESC);

CREATE TABLE IF NOT EXISTS app_releases (
  id TEXT PRIMARY KEY,
  channel TEXT NOT NULL CHECK (channel IN ('stable', 'dev')),
  version TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  assets_json TEXT NOT NULL DEFAULT '{}',
  checksums_json TEXT NOT NULL DEFAULT '{}',
  commit_sha TEXT,
  published_at TEXT NOT NULL,
  UNIQUE(channel, version)
);

CREATE INDEX IF NOT EXISTS idx_app_releases_channel ON app_releases(channel, published_at DESC);

CREATE TABLE IF NOT EXISTS crashes (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  app_version TEXT NOT NULL,
  os TEXT NOT NULL,
  os_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  cpu TEXT NOT NULL DEFAULT '',
  ram_mb INTEGER NOT NULL DEFAULT 0,
  process_rss_mb REAL NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'panic',
  summary TEXT NOT NULL,
  stacktrace TEXT NOT NULL DEFAULT '',
  breadcrumbs_json TEXT NOT NULL DEFAULT '[]',
  active_extensions_json TEXT NOT NULL DEFAULT '[]',
  client_ip TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  country TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL DEFAULT '',
  asn TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'triaged', 'resolved', 'ignored')),
  github_issue_url TEXT,
  github_issue_number INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_crashes_fingerprint ON crashes(fingerprint);
CREATE INDEX IF NOT EXISTS idx_crashes_created_at ON crashes(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_crashes_status ON crashes(status);

CREATE TABLE IF NOT EXISTS telemetry_events (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  app_version TEXT NOT NULL,
  os TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  install_id_hash TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}',
  client_ip TEXT NOT NULL DEFAULT '',
  country TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_telemetry_created_at ON telemetry_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_event_type ON telemetry_events(event_type);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  token_hash TEXT NOT NULL UNIQUE,
  ip_hash TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);

CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  scope TEXT NOT NULL,
  token_prefix TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  client_ip TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);
