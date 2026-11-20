package storage

import (
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	_ "modernc.org/sqlite"
)

const busyTimeoutMS = 5000

type Storage struct {
	path    string
	writeDB *sql.DB
	readDB  *sql.DB

	dataKeys       map[int64]cipher.AEAD
	currentKeyID   int64
	keyOutcome     KeyOutcome
	streamGuardKey []byte // HMAC key for the stream authentication fingerprint (R5.8)
	dedupKey       []byte // HMAC key for deduplication keys (R3.7)

	w *writer
}

// New opens the database, applies the migrations and opens the data keys with the master key (R2.9). previousKey
// is ACKBIRD_MASTER_KEY_PREVIOUS and may be nil.
func New(path string, masterKey, previousKey []byte) (*Storage, error) {
	if err := createPrivateFile(path); err != nil {
		return nil, err
	}

	// secure_delete overwrites deleted content with zeros instead of leaving it in free pages (R6.18, LGPD).
	writeDB, err := open(path, "_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)")
	if err != nil {
		return nil, err
	}
	writeDB.SetMaxOpenConns(1)

	var mode string
	if err := writeDB.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if mode != "wal" {
		writeDB.Close()
		return nil, fmt.Errorf("%s: journal mode is %q, WAL is required (network file systems may not support it)", path, mode)
	}

	if err := migrate(writeDB); err != nil {
		writeDB.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	readDB, err := open(path, "_pragma=query_only(1)")
	if err != nil {
		writeDB.Close()
		return nil, err
	}
	readDB.SetMaxOpenConns(max(4, runtime.NumCPU()*2))

	s := &Storage{path: path, writeDB: writeDB, readDB: readDB}
	if err := s.openKeyring(masterKey, previousKey, time.Now()); err != nil {
		s.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := s.startWriter(); err != nil {
		s.Close()
		return nil, fmt.Errorf("%s: start writer: %w", path, err)
	}
	return s, nil
}

func open(path, pragmas string) (*sql.DB, error) {
	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(%d)&_pragma=cache_size(-16000)&%s", path, busyTimeoutMS, pragmas)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return db, nil
}

func createPrivateFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("ACKBIRD_DATABASE_PATH: %w", err)
	}
	return f.Close()
}

// Close stores every event already queued, then closes the database.
func (s *Storage) Close() error {
	s.stopWriter()
	return errors.Join(s.readDB.Close(), s.writeDB.Close())
}
