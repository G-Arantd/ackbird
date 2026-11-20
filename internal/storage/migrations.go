package storage

import (
	"database/sql"
	"fmt"
)

var migrations = []string{
	// 1: initial schema
	`
	CREATE TABLE channels (
		id              TEXT    PRIMARY KEY,
		created_at      INTEGER NOT NULL,
		orphaned_at     INTEGER,
		forced_pause_at INTEGER
	) STRICT;

	CREATE TABLE config_files (
		hash    BLOB PRIMARY KEY CHECK (length(hash) = 32),
		content BLOB NOT NULL
	) STRICT, WITHOUT ROWID;

	CREATE TABLE channel_versions (
		channel_id         TEXT    NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
		version            INTEGER NOT NULL,
		created_at         INTEGER NOT NULL,
		yaml_path          TEXT    NOT NULL,
		yaml_hash          BLOB    NOT NULL REFERENCES config_files(hash),
		ingest_script_path TEXT    NOT NULL,
		ingest_script_hash BLOB    NOT NULL REFERENCES config_files(hash),
		stream_script_path TEXT    NOT NULL,
		stream_script_hash BLOB    NOT NULL REFERENCES config_files(hash),
		PRIMARY KEY (channel_id, version)
	) STRICT, WITHOUT ROWID;

	CREATE TABLE data_keys (
		key_id      INTEGER PRIMARY KEY,
		wrapped_key BLOB    NOT NULL,
		created_at  INTEGER NOT NULL,
		rotated_at  INTEGER
	) STRICT;

	CREATE TABLE events (
		id         TEXT    PRIMARY KEY CHECK (length(id) = 26),
		channel_id TEXT    NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
		event_type TEXT    NOT NULL,
		created_at INTEGER NOT NULL,
		acked_at   INTEGER,
		key_id     INTEGER NOT NULL REFERENCES data_keys(key_id),
		scheme     TEXT    NOT NULL,
		sealed     BLOB    NOT NULL
	) STRICT, WITHOUT ROWID;

	CREATE INDEX events_pending ON events (channel_id, id)       WHERE acked_at IS NULL;
	CREATE INDEX events_acked   ON events (channel_id, acked_at) WHERE acked_at IS NOT NULL;

	CREATE TABLE stream_blocks (
		channel_id    TEXT    PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
		blocked_until INTEGER NOT NULL,
		strikes       INTEGER NOT NULL CHECK (strikes >= 1),
		last_block_at INTEGER NOT NULL,
		auth_mac      BLOB    NOT NULL CHECK (length(auth_mac) = 32)
	) STRICT, WITHOUT ROWID;

	CREATE TABLE audit_log (
		id         TEXT    PRIMARY KEY CHECK (length(id) = 26),
		created_at INTEGER NOT NULL,
		category   TEXT    NOT NULL,
		action     TEXT    NOT NULL,
		severity   TEXT    NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
		channel_id TEXT,
		actor      TEXT    NOT NULL,
		details    TEXT
	) STRICT, WITHOUT ROWID;

	CREATE INDEX audit_created ON audit_log (created_at);
	CREATE INDEX audit_channel ON audit_log (channel_id, id);

	CREATE TABLE users (
		name        TEXT    PRIMARY KEY,
		token_hash  BLOB    NOT NULL UNIQUE CHECK (length(token_hash) = 32),
		permissions TEXT    NOT NULL,
		channels    TEXT    NOT NULL,
		bootstrap   INTEGER NOT NULL DEFAULT 0 CHECK (bootstrap IN (0, 1)),
		created_at  INTEGER NOT NULL,
		updated_at  INTEGER NOT NULL
	) STRICT, WITHOUT ROWID;

	CREATE UNIQUE INDEX users_single_bootstrap ON users (bootstrap) WHERE bootstrap = 1;

	CREATE TABLE dedup_keys (
		channel_id TEXT    NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
		key_hash   BLOB    NOT NULL CHECK (length(key_hash) = 32),
		event_id   TEXT    NOT NULL,
		expires_at INTEGER NOT NULL,
		audited    INTEGER NOT NULL DEFAULT 0 CHECK (audited IN (0, 1)),
		PRIMARY KEY (channel_id, key_hash)
	) STRICT, WITHOUT ROWID;

	CREATE INDEX dedup_expires ON dedup_keys (expires_at);
	`,
}

func migrate(db *sql.DB) error {
	var current int
	if err := db.QueryRow("PRAGMA user_version").Scan(&current); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if current > len(migrations) {
		return fmt.Errorf("database schema version %d is newer than this binary supports (%d); upgrade AckBird", current, len(migrations))
	}

	for v := current; v < len(migrations); v++ {
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
		if _, err := tx.Exec(migrations[v]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v+1)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: set version: %w", v+1, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
	}
	return nil
}
