CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
CREATE TABLE agents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,      -- an id is never reused
  name TEXT NOT NULL UNIQUE,
  sealed_key BLOB NOT NULL,
  enrolled_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'never_connected'
    CHECK (status IN ('never_connected', 'active', 'disconnected')),
  connected_at INTEGER, disconnected_at INTEGER, last_seen_at INTEGER,
  version TEXT, uname TEXT, agent_ip TEXT, peer_ip TEXT, merged_sum TEXT,
  tx_global INTEGER NOT NULL DEFAULT 0,
  rx_seq INTEGER NOT NULL DEFAULT 0,
  rx_reset INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE enrollment_tokens (
  id INTEGER PRIMARY KEY, token_hash BLOB NOT NULL UNIQUE, agent_name TEXT,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, used_by TEXT
) STRICT;
