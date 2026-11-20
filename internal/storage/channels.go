package storage

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"
)

type ChannelVersion struct {
	ChannelID        string
	YAMLPath         string
	YAML             []byte
	IngestScriptPath string
	IngestScript     []byte
	StreamScriptPath string
	StreamScript     []byte
}

func (s *Storage) SaveChannelVersion(v ChannelVersion, keep int, now time.Time) (bool, error) {
	yamlHash := sha256.Sum256(v.YAML)
	ingestHash := sha256.Sum256(v.IngestScript)
	streamHash := sha256.Sum256(v.StreamScript)

	tx, err := s.writeDB.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`INSERT INTO channels (id, created_at) VALUES (?, ?) ON CONFLICT (id) DO NOTHING`,
		v.ChannelID, now.UnixMilli()); err != nil {
		return false, err
	}

	var lastYAML, lastIngest, lastStream []byte
	var lastYAMLPath, lastIngestPath, lastStreamPath string
	err = tx.QueryRow(`
		SELECT yaml_path, yaml_hash, ingest_script_path, ingest_script_hash, stream_script_path, stream_script_hash
		FROM channel_versions WHERE channel_id = ? ORDER BY version DESC LIMIT 1`, v.ChannelID).
		Scan(&lastYAMLPath, &lastYAML, &lastIngestPath, &lastIngest, &lastStreamPath, &lastStream)
	switch {
	case err == nil:
		if bytes.Equal(lastYAML, yamlHash[:]) && bytes.Equal(lastIngest, ingestHash[:]) && bytes.Equal(lastStream, streamHash[:]) &&
			lastYAMLPath == v.YAMLPath && lastIngestPath == v.IngestScriptPath && lastStreamPath == v.StreamScriptPath {
			return false, tx.Commit()
		}
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	}

	for _, f := range []struct {
		hash    [32]byte
		content []byte
	}{{yamlHash, v.YAML}, {ingestHash, v.IngestScript}, {streamHash, v.StreamScript}} {
		compressed, err := gzipBytes(f.content)
		if err != nil {
			return false, err
		}
		if _, err := tx.Exec(`INSERT INTO config_files (hash, content) VALUES (?, ?) ON CONFLICT (hash) DO NOTHING`,
			f.hash[:], compressed); err != nil {
			return false, err
		}
	}

	var version int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(version), 0) + 1 FROM channel_versions WHERE channel_id = ?`,
		v.ChannelID).Scan(&version); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`
		INSERT INTO channel_versions (channel_id, version, created_at, yaml_path, yaml_hash,
			ingest_script_path, ingest_script_hash, stream_script_path, stream_script_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.ChannelID, version, now.UnixMilli(), v.YAMLPath, yamlHash[:],
		v.IngestScriptPath, ingestHash[:], v.StreamScriptPath, streamHash[:]); err != nil {
		return false, err
	}

	if _, err := tx.Exec(`DELETE FROM channel_versions WHERE channel_id = ? AND version <= ?`,
		v.ChannelID, version-keep); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`
		DELETE FROM config_files WHERE hash NOT IN (
			SELECT yaml_hash FROM channel_versions
			UNION SELECT ingest_script_hash FROM channel_versions
			UNION SELECT stream_script_hash FROM channel_versions)`); err != nil {
		return false, err
	}

	return true, tx.Commit()
}

func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type StoredChannel struct {
	Version       ChannelVersion
	Orphaned      bool
	ForcedPauseAt time.Time // zero when there is no forced pause
}

// LoadChannels returns the latest version of every stored channel. A channel whose stored content cannot be
// decompressed is reported in the map instead of failing the whole load (R6.15).
func (s *Storage) LoadChannels() ([]StoredChannel, map[string]error, error) {
	rows, err := s.readDB.Query(`
		SELECT c.id, c.orphaned_at, c.forced_pause_at, v.yaml_path, y.content,
			v.ingest_script_path, i.content, v.stream_script_path, st.content
		FROM channels c
		JOIN channel_versions v ON v.channel_id = c.id
			AND v.version = (SELECT MAX(version) FROM channel_versions WHERE channel_id = c.id)
		JOIN config_files y  ON y.hash  = v.yaml_hash
		JOIN config_files i  ON i.hash  = v.ingest_script_hash
		JOIN config_files st ON st.hash = v.stream_script_hash
		ORDER BY c.id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var list []StoredChannel
	broken := make(map[string]error)
	for rows.Next() {
		var sc StoredChannel
		var orphaned, pause sql.NullInt64
		var yaml, ingest, stream []byte
		if err := rows.Scan(&sc.Version.ChannelID, &orphaned, &pause, &sc.Version.YAMLPath, &yaml,
			&sc.Version.IngestScriptPath, &ingest, &sc.Version.StreamScriptPath, &stream); err != nil {
			return nil, nil, err
		}
		sc.Orphaned = orphaned.Valid
		if pause.Valid {
			sc.ForcedPauseAt = time.UnixMilli(pause.Int64).UTC()
		}
		if err := unpackVersion(&sc.Version, yaml, ingest, stream); err != nil {
			broken[sc.Version.ChannelID] = err
			continue
		}
		list = append(list, sc)
	}
	return list, broken, rows.Err()
}

func unpackVersion(v *ChannelVersion, yaml, ingest, stream []byte) error {
	for _, f := range []struct {
		name string
		dst  *[]byte
		src  []byte
	}{{"yaml", &v.YAML, yaml}, {"ingest script", &v.IngestScript, ingest}, {"stream script", &v.StreamScript, stream}} {
		var err error
		if *f.dst, err = gunzipBytes(f.src); err != nil {
			return fmt.Errorf("stored %s is corrupted: %w", f.name, err)
		}
	}
	return nil
}

// SetChannelOrphaned records whether a channel runs without its file (R6.14). Only a real change is written, so
// calling it on every reload does not touch the database for channels whose state did not change.
func (s *Storage) SetChannelOrphaned(id string, orphaned bool, now time.Time) error {
	var err error
	if orphaned {
		_, err = s.writeDB.Exec(`UPDATE channels SET orphaned_at = ? WHERE id = ? AND orphaned_at IS NULL`, now.UnixMilli(), id)
	} else {
		_, err = s.writeDB.Exec(`UPDATE channels SET orphaned_at = NULL WHERE id = ? AND orphaned_at IS NOT NULL`, id)
	}
	return err
}

func gunzipBytes(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

// ErrChannelNotFound means the database has no channel with this id.
var ErrChannelNotFound = errors.New("channel not found")

// ChannelCounts is what a channel delete removes (R6.4, R6.16).
type ChannelCounts struct {
	Pending int64 // never delivered
	Acked   int64
}

// CountChannelEvents counts the events of a stored channel; ErrChannelNotFound when it is not stored.
func (s *Storage) CountChannelEvents(ctx context.Context, id string) (ChannelCounts, error) {
	return countChannelEvents(ctx, s.readDB, id)
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func countChannelEvents(ctx context.Context, db queryRower, id string) (ChannelCounts, error) {
	var c ChannelCounts
	var exists bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM channels WHERE id = ?),
			(SELECT count(*) FROM events WHERE channel_id = ? AND acked_at IS NULL),
			(SELECT count(*) FROM events WHERE channel_id = ? AND acked_at IS NOT NULL)`, id, id, id).
		Scan(&exists, &c.Pending, &c.Acked)
	if err == nil && !exists {
		err = ErrChannelNotFound
	}
	return c, err
}

// LatestYAMLPath returns the file name of the latest stored version (R6.13), used to find the file of a channel
// that does not run (R6.17).
func (s *Storage) LatestYAMLPath(ctx context.Context, id string) (string, error) {
	var name string
	err := s.readDB.QueryRowContext(ctx, `SELECT yaml_path FROM channel_versions WHERE channel_id = ? ORDER BY version DESC LIMIT 1`, id).
		Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrChannelNotFound
	}
	return name, err
}

// ChannelIDs lists every stored channel, running or not.
func (s *Storage) ChannelIDs(ctx context.Context) ([]string, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT id FROM channels ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// DeleteChannel removes a channel and, by cascade, its versions, events, dedup keys and stream block (R6.4), plus
// the stored files no other version uses. The audit log stays. With secure_delete the deleted content is overwritten
// (R6.18); CheckpointWAL then clears the copies still in the WAL.
func (s *Storage) DeleteChannel(ctx context.Context, id string) (ChannelCounts, error) {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return ChannelCounts{}, err
	}
	defer tx.Rollback()
	counts, err := countChannelEvents(ctx, tx, id)
	if err != nil {
		return counts, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM channels WHERE id = ?`, id); err != nil {
		return counts, err
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM config_files WHERE hash NOT IN (
			SELECT yaml_hash FROM channel_versions
			UNION SELECT ingest_script_hash FROM channel_versions
			UNION SELECT stream_script_hash FROM channel_versions)`); err != nil {
		return counts, err
	}
	return counts, tx.Commit()
}

// CheckpointWAL copies the WAL into the database and truncates it, so content deleted from the database is not kept
// in older WAL frames (R6.18).
func (s *Storage) CheckpointWAL(ctx context.Context) error {
	_, err := s.writeDB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// SetForcedPause keeps a channel paused in the database when its delete could not remove the file (R6.5).
func (s *Storage) SetForcedPause(ctx context.Context, id string, at time.Time) error {
	_, err := s.writeDB.ExecContext(ctx, `UPDATE channels SET forced_pause_at = ? WHERE id = ?`, at.UnixMilli(), id)
	return err
}

// ClearForcedPause lifts the database pause (channel resume) and reports whether there was one.
func (s *Storage) ClearForcedPause(ctx context.Context, id string) (bool, error) {
	res, err := s.writeDB.ExecContext(ctx, `UPDATE channels SET forced_pause_at = NULL WHERE id = ? AND forced_pause_at IS NOT NULL`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
