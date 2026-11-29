-- Atomic OAuth 2.1 state + atomic fixed-window rate limits (zero KV writes)
CREATE TABLE IF NOT EXISTS oauth_store (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  expires_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_oauth_store_exp ON oauth_store (expires_at_ms);

CREATE TABLE IF NOT EXISTS request_guards (
  bucket TEXT PRIMARY KEY,
  window_start_ms INTEGER NOT NULL,
  count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_request_guards_window ON request_guards (window_start_ms);
