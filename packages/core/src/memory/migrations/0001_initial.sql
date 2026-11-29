-- BLACKVEIL (brain.db) Initial Schema (0001_initial.sql)
-- Canonical DDL from docs/DATABASE.md §4, §5.1, §6.1

-- 1. Schema migration tracking
CREATE TABLE schema_migrations (
  version         INTEGER PRIMARY KEY,
  name            TEXT NOT NULL,
  checksum_sha256 TEXT NOT NULL CHECK (length(checksum_sha256) = 64),
  applied_at      INTEGER NOT NULL
) STRICT;

-- 2. Key-value daemon & vector index metadata
CREATE TABLE brain_meta (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;

-- 3. Registered workspaces (canonicalized Windows paths, case-insensitive)
CREATE TABLE workspaces (
  id             TEXT PRIMARY KEY,
  root_path      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  ws_hash_10     TEXT NOT NULL UNIQUE CHECK (length(ws_hash_10) = 10),
  name           TEXT NOT NULL,
  trust_preset   TEXT NOT NULL DEFAULT 'balanced'
                   CHECK (trust_preset IN ('strict', 'balanced', 'dev_fast')),
  last_sync_hash TEXT,
  last_sync_at   INTEGER,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
) STRICT;

-- 4. Durable shared memories (indexed in FTS5 & optional sqlite-vec)
CREATE TABLE memories (
  seq            INTEGER PRIMARY KEY AUTOINCREMENT,
  id             TEXT NOT NULL UNIQUE,
  scope          TEXT NOT NULL CHECK (scope IN ('global', 'workspace')),
  workspace_id   TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
  type           TEXT NOT NULL CHECK (type IN ('ADR', 'task', 'summary', 'preference')),
  title          TEXT NOT NULL CHECK (length(title) > 0),
  content        TEXT NOT NULL,
  content_hash   TEXT NOT NULL CHECK (length(content_hash) = 64),
  tags_json      TEXT NOT NULL DEFAULT '[]',
  tags_text      TEXT NOT NULL DEFAULT '',
  source_agent   TEXT NOT NULL,
  pinned         INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
  ttl_expires_at INTEGER,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  CHECK (
    (scope = 'global' AND workspace_id IS NULL) OR
    (scope = 'workspace' AND workspace_id IS NOT NULL)
  )
) STRICT;

-- 5. Root delegation traces
CREATE TABLE traces (
  trace_id     TEXT PRIMARY KEY,
  short_id     TEXT NOT NULL UNIQUE CHECK (length(short_id) = 12),
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  root_agent   TEXT NOT NULL,
  status       TEXT NOT NULL
                 CHECK (status IN ('running', 'completed', 'failed', 'cancelled', 'halted_kill', 'aborted_crash')),
  token_cap    INTEGER NOT NULL CHECK (token_cap > 0),
  usd_cap      REAL NOT NULL CHECK (usd_cap >= 0.0),
  tokens_used  INTEGER NOT NULL DEFAULT 0 CHECK (tokens_used >= 0),
  usd_used     REAL NOT NULL DEFAULT 0.0 CHECK (usd_used >= 0.0),
  started_at   INTEGER NOT NULL,
  ended_at     INTEGER
) STRICT;

-- 6. Call-tree spans (delegations & tool executions)
CREATE TABLE spans (
  span_id          TEXT PRIMARY KEY,
  short_id         TEXT NOT NULL UNIQUE CHECK (length(short_id) = 12),
  trace_id         TEXT NOT NULL REFERENCES traces(trace_id) ON DELETE CASCADE,
  parent_span_id   TEXT REFERENCES spans(span_id) ON DELETE CASCADE,
  depth            INTEGER NOT NULL CHECK (depth >= 0 AND depth <= 5),
  agent_id         TEXT NOT NULL,
  tool_name        TEXT NOT NULL,
  task_hash        TEXT,
  risk_tier        INTEGER NOT NULL CHECK (risk_tier IN (1, 2, 3)),
  status           TEXT NOT NULL
                     CHECK (status IN ('running', 'waiting_approval', 'completed', 'denied', 'blocked', 'failed', 'timeout', 'halted_kill', 'aborted_crash')),
  guard_code       TEXT,
  untrusted_source TEXT,
  input_json       TEXT,
  output_json      TEXT,
  error_json       TEXT,
  lock_wait_ms     INTEGER NOT NULL DEFAULT 0 CHECK (lock_wait_ms >= 0),
  duration_ms      INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
  tokens_in        INTEGER NOT NULL DEFAULT 0 CHECK (tokens_in >= 0),
  tokens_out       INTEGER NOT NULL DEFAULT 0 CHECK (tokens_out >= 0),
  usd_cost         REAL NOT NULL DEFAULT 0.0 CHECK (usd_cost >= 0.0),
  started_at       INTEGER NOT NULL,
  ended_at         INTEGER
) STRICT;

-- 7. High-volume append-only audit & live activity ledger (never FTS5-indexed)
CREATE TABLE action_logs (
  log_id       INTEGER PRIMARY KEY AUTOINCREMENT,
  trace_id     TEXT REFERENCES traces(trace_id) ON DELETE SET NULL,
  span_id      TEXT REFERENCES spans(span_id) ON DELETE SET NULL,
  workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
  event_type   TEXT NOT NULL,
  actor        TEXT NOT NULL,
  risk_tier    INTEGER CHECK (risk_tier IS NULL OR risk_tier IN (1, 2, 3)),
  status       TEXT NOT NULL,
  summary      TEXT NOT NULL,
  meta_json    TEXT,
  created_at   INTEGER NOT NULL
) STRICT;

-- 8. Tier-3 approval queue & scoped trace grants
CREATE TABLE approvals (
  approval_id          TEXT PRIMARY KEY,
  trace_id             TEXT NOT NULL REFERENCES traces(trace_id) ON DELETE CASCADE,
  span_id              TEXT NOT NULL REFERENCES spans(span_id) ON DELETE CASCADE,
  agent_id             TEXT NOT NULL,
  risk_trigger         TEXT NOT NULL,
  reversibility        TEXT NOT NULL CHECK (reversibility IN ('reversible_snapshot', 'irreversible')),
  untrusted_source     TEXT,
  payload_preview_json TEXT NOT NULL,
  scope_grant_json     TEXT,
  status               TEXT NOT NULL
                         CHECK (status IN ('pending', 'approved_once', 'approved_for_trace', 'denied', 'expired', 'revoked_kill')),
  decision_note        TEXT,
  expires_at           INTEGER NOT NULL,
  created_at           INTEGER NOT NULL,
  decided_at           INTEGER,
  CHECK (expires_at > created_at)
) STRICT;

-- 9. Daemon-enforced file lease locks (case-insensitive Windows paths)
CREATE TABLE file_locks (
  canonical_path TEXT NOT NULL COLLATE NOCASE,
  span_id        TEXT NOT NULL REFERENCES spans(span_id) ON DELETE CASCADE,
  workspace_id   TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  agent_id       TEXT NOT NULL,
  mode           TEXT NOT NULL CHECK (mode IN ('read', 'write')),
  acquired_at    INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  PRIMARY KEY (canonical_path COLLATE NOCASE, span_id),
  CHECK (expires_at > acquired_at)
) STRICT;

-- 10. Tier-2 shadow-copy & pre-restore safety snapshots
CREATE TABLE snapshots (
  snapshot_id   TEXT PRIMARY KEY,
  trace_id      TEXT REFERENCES traces(trace_id) ON DELETE SET NULL,
  span_id       TEXT REFERENCES spans(span_id) ON DELETE SET NULL,
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  agent_id      TEXT NOT NULL,
  kind          TEXT NOT NULL CHECK (kind IN ('tier2_pre_mutation', 'pre_restore_safety')),
  manifest_path TEXT NOT NULL,
  git_head      TEXT,
  file_count    INTEGER NOT NULL CHECK (file_count >= 0),
  size_bytes    INTEGER NOT NULL CHECK (size_bytes >= 0),
  pinned        INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
  restored_at   INTEGER,
  created_at    INTEGER NOT NULL
) STRICT;

-- 11. Out-of-repo Git worktrees (isolation: "worktree")
CREATE TABLE worktrees (
  worktree_id   TEXT PRIMARY KEY,
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  span_id       TEXT REFERENCES spans(span_id) ON DELETE SET NULL,
  branch_name   TEXT NOT NULL,
  worktree_path TEXT NOT NULL COLLATE NOCASE,
  base_head     TEXT NOT NULL,
  status        TEXT NOT NULL CHECK (status IN ('active', 'merged', 'pruned', 'retained_dirty')),
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
) STRICT;

-- 12. Persistent async vector embedding queue
CREATE TABLE embedding_jobs (
  memory_id     TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
  content_hash  TEXT NOT NULL CHECK (length(content_hash) = 64),
  status        TEXT NOT NULL CHECK (status IN ('pending', 'processing', 'failed')),
  attempts      INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_retry_at INTEGER NOT NULL,
  last_error    TEXT,
  updated_at    INTEGER NOT NULL
) STRICT;

-- External-Content FTS5 (memories_fts) & Triggers
CREATE VIRTUAL TABLE memories_fts USING fts5(
  title,
  content,
  tags_text,
  content='memories',
  content_rowid='seq',
  tokenize="unicode61 remove_diacritics 2",
  prefix='2 3'
);

CREATE TRIGGER trg_memories_ai AFTER INSERT ON memories BEGIN
  INSERT INTO memories_fts(rowid, title, content, tags_text)
  VALUES (new.seq, new.title, new.content, new.tags_text);
END;

CREATE TRIGGER trg_memories_ad AFTER DELETE ON memories BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, title, content, tags_text)
  VALUES ('delete', old.seq, old.title, old.content, old.tags_text);
END;

CREATE TRIGGER trg_memories_au AFTER UPDATE OF title, content, tags_text ON memories BEGIN
  INSERT INTO memories_fts(memories_fts, rowid, title, content, tags_text)
  VALUES ('delete', old.seq, old.title, old.content, old.tags_text);
  INSERT INTO memories_fts(rowid, title, content, tags_text)
  VALUES (new.seq, new.title, new.content, new.tags_text);
END;

-- Production B-Tree, Partial & Unique Indexes
-- memories
CREATE INDEX idx_memories_ws_recent
  ON memories (workspace_id, scope, pinned DESC, updated_at DESC);
CREATE INDEX idx_memories_ws_type
  ON memories (workspace_id, scope, type, pinned DESC, updated_at DESC);
CREATE INDEX idx_memories_ttl
  ON memories (ttl_expires_at ASC) WHERE ttl_expires_at IS NOT NULL;

-- traces & spans
CREATE INDEX idx_traces_ws_started
  ON traces (workspace_id, started_at DESC, trace_id DESC);
CREATE INDEX idx_traces_started
  ON traces (started_at DESC, trace_id DESC);
CREATE INDEX idx_traces_active
  ON traces (status) WHERE status = 'running';

CREATE INDEX idx_spans_trace_parent
  ON spans (trace_id, parent_span_id, started_at ASC);
CREATE INDEX idx_spans_trace_taskhash
  ON spans (trace_id, task_hash) WHERE task_hash IS NOT NULL;
CREATE INDEX idx_spans_active
  ON spans (status, agent_id) WHERE status IN ('running', 'waiting_approval');

-- action_logs
CREATE INDEX idx_action_logs_created
  ON action_logs (created_at DESC, log_id DESC);
CREATE INDEX idx_action_logs_ws_created
  ON action_logs (workspace_id, created_at DESC, log_id DESC);
CREATE INDEX idx_action_logs_trace
  ON action_logs (trace_id) WHERE trace_id IS NOT NULL;
CREATE INDEX idx_action_logs_span
  ON action_logs (span_id) WHERE span_id IS NOT NULL;

-- approvals & file_locks
CREATE INDEX idx_approvals_pending
  ON approvals (expires_at ASC) WHERE status = 'pending';
CREATE INDEX idx_approvals_trace_status
  ON approvals (trace_id, status);
CREATE INDEX idx_approvals_span
  ON approvals (span_id);

CREATE UNIQUE INDEX uq_file_locks_exclusive
  ON file_locks (canonical_path COLLATE NOCASE) WHERE mode = 'write';
CREATE INDEX idx_file_locks_span
  ON file_locks (span_id);
CREATE INDEX idx_file_locks_ws
  ON file_locks (workspace_id);
CREATE INDEX idx_file_locks_expires
  ON file_locks (expires_at ASC);

-- snapshots, worktrees & embedding_jobs
CREATE INDEX idx_snapshots_ws_created
  ON snapshots (workspace_id, created_at DESC);
CREATE INDEX idx_snapshots_prune
  ON snapshots (created_at ASC) WHERE pinned = 0;
CREATE INDEX idx_snapshots_trace
  ON snapshots (trace_id) WHERE trace_id IS NOT NULL;
CREATE INDEX idx_snapshots_span
  ON snapshots (span_id) WHERE span_id IS NOT NULL;

CREATE INDEX idx_worktrees_ws_status
  ON worktrees (workspace_id, status);
CREATE INDEX idx_worktrees_dirty
  ON worktrees (status) WHERE status IN ('active', 'retained_dirty');
CREATE INDEX idx_worktrees_span
  ON worktrees (span_id) WHERE span_id IS NOT NULL;

CREATE INDEX idx_embedding_jobs_poll
  ON embedding_jobs (next_retry_at ASC) WHERE status IN ('pending', 'failed');
