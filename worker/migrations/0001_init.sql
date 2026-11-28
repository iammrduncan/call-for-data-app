-- Initial D1 schema for Call for Data submissions and deletion tracking.

CREATE TABLE IF NOT EXISTS submissions (
  id TEXT PRIMARY KEY,
  handle TEXT NOT NULL,
  email TEXT NOT NULL,
  consent_version TEXT NOT NULL,
  consent_accepted_at TEXT NOT NULL,
  notes TEXT,
  filename TEXT NOT NULL,
  declared_size_bytes INTEGER NOT NULL CHECK (declared_size_bytes > 0),
  uploaded_size_bytes INTEGER,
  upload_mode TEXT NOT NULL CHECK (upload_mode IN ('single', 'multipart')),
  part_size_bytes INTEGER,
  total_parts INTEGER NOT NULL DEFAULT 1 CHECK (total_parts >= 1),
  r2_prefix TEXT NOT NULL,
  r2_key TEXT NOT NULL,
  r2_upload_id TEXT,
  r2_etag TEXT,
  upload_token_hash TEXT,
  upload_expires_at TEXT NOT NULL,
  requester_ip_hash TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending', 'uploading', 'completed', 'aborted', 'deleted')),
  created_at TEXT NOT NULL,
  completed_at TEXT,
  deleted_at TEXT,
  deletion_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_submissions_email ON submissions (lower(email));
CREATE INDEX IF NOT EXISTS idx_submissions_handle ON submissions (lower(handle));
CREATE INDEX IF NOT EXISTS idx_submissions_status ON submissions (status);
CREATE INDEX IF NOT EXISTS idx_submissions_created_at ON submissions (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_submissions_ip_created ON submissions (requester_ip_hash, created_at DESC);
