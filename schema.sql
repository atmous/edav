CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY,
  salt TEXT NOT NULL,
  wrapped_key TEXT NOT NULL,
  wrap_nonce TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS blobs (
  username TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  nonce BLOB NOT NULL,
  data BLOB NOT NULL,
  size INTEGER NOT NULL,
  PRIMARY KEY (username, blob_id)
);
CREATE TABLE IF NOT EXISTS entries (
  username TEXT NOT NULL,
  path_hash TEXT NOT NULL,
  path_enc TEXT NOT NULL,
  is_dir INTEGER NOT NULL,
  blob_id TEXT,
  size INTEGER NOT NULL DEFAULT 0,
  mtime INTEGER NOT NULL,
  deleted_at INTEGER,
  chunked INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (username, path_hash)
);
CREATE TABLE IF NOT EXISTS versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  path_hash TEXT NOT NULL,
  blob_id TEXT NOT NULL,
  size INTEGER NOT NULL,
  mtime INTEGER NOT NULL,
  prev_hash TEXT,
  version_hash TEXT NOT NULL
);
