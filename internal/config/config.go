package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/G-Arantd/ackbird/internal/util/duration"
	"go.yaml.in/yaml/v3"
)

const (
	defaultConfigPath = "ackbird.yaml"

	defaultPort           = "5107"
	defaultDatabasePath   = "ackbird.db"
	defaultChannelsDir    = "channels"
	defaultMiddlewaresDir = "middlewares"

	// DefaultSocketPath is the CLI socket when ACKBIRD_SOCKET_PATH is not set (R4.17).
	DefaultSocketPath = "ackbird.sock"

	minTokenLen      = 32
	masterKeySize    = 32   // AES-256
	maxMasterKeyFile = 1024 // a base64 key has 44 characters; anything larger is a wrong path
	masterKeyHint    = "generate with: openssl rand -base64 32"

	defaultHousekeepingInterval = 1 * time.Hour
	minHousekeepingInterval     = 1 * time.Minute

	defaultAuditRetention = 90 * duration.Day // R1.1, R1.10
	minAuditRetention     = duration.Day      // R1.10: a shorter value would erase the trail right after writing it

	defaultAckedRetention   = duration.Day
	defaultPendingRetention = 7 * duration.Day

	defaultMaxBodyCeiling = 25 * MB
	hardCeilingBytes      = 500 * MB

	defaultDedupWindow    = duration.Day
	defaultDedupMaxWindow = 7 * duration.Day

	defaultStreamMaxReplacements   = 3
	minStreamMaxReplacements       = 2
	defaultStreamReplacementWindow = 5 * time.Minute
	defaultStreamBlockBase         = 15 * time.Minute
	defaultStreamBlockMax          = 24 * time.Hour

	defaultConfigHistory = 10
	minConfigHistory     = 1
	maxConfigHistory     = 100

	defaultLogLevel  = slog.LevelInfo
	defaultLogFormat = "json"

	defaultAlertsMaxPendingCount = 1000
	minAlertsMaxPendingCount     = 1
)

var logLevels = map[string]slog.Level{
	"debug": slog.LevelDebug,
	"info":  slog.LevelInfo,
	"warn":  slog.LevelWarn,
	"error": slog.LevelError,
}

type BootstrapUser struct {
	Name        string `yaml:"name" json:"name"`
	PayloadRead bool   `yaml:"payload_read" json:"payload_read"`
	Token       string `yaml:"token" json:"-"`
}

func (b BootstrapUser) validate() error {
	if len(b.Token) < minTokenLen {
		return fmt.Errorf("bootstrap_user.token: must be at least %d characters", minTokenLen)
	}
	return nil
}

type serverFile struct {
	BootstrapUser BootstrapUser `yaml:"bootstrap_user"`
}

var envRef = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)

func loadServerFile(path string) (*serverFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("ACKBIRD_CONFIG_PATH: %w", err)
	}
	defer f.Close()

	var sf serverFile
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&sf); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: file is empty; bootstrap_user is required", path)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	ref := envRef.FindStringSubmatch(strings.TrimSpace(sf.BootstrapUser.Token))
	if ref == nil {
		return nil, fmt.Errorf("%s: bootstrap_user.token must reference an environment variable, e.g. ${ACKBIRD_ADMIN_TOKEN}", path)
	}
	token := os.Getenv(ref[1])
	if token == "" {
		return nil, fmt.Errorf("%s: bootstrap_user.token: environment variable %s is not set", path, ref[1])
	}
	sf.BootstrapUser.Token = token

	if err := sf.BootstrapUser.validate(); err != nil {
		return nil, err
	}
	return &sf, nil
}

type StreamGuardConfig struct {
	MaxReplacements   int
	ReplacementWindow time.Duration
	BlockBase         time.Duration
	BlockMax          time.Duration
}

type ReloadReport struct {
	Added      []string
	Updated    []string
	Orphaned   []string
	Restored   []string
	Paused     []string
	Resumed    []string
	Invalid    map[string]error
	EnvMissing map[string][]string
}

type Config struct {
	mu                    sync.RWMutex
	reloadMu              sync.Mutex
	BootstrapUser         BootstrapUser
	Port                  string
	DatabasePath          string
	ChannelsDir           string
	MiddlewaresDir        string
	SocketPath            string
	MasterKey             []byte `json:"-"`
	PreviousMasterKey     []byte `json:"-"`
	StreamGuard           StreamGuardConfig
	HousekeepingInterval  time.Duration
	AuditRetention        time.Duration
	AckedRetention        time.Duration
	PendingRetention      time.Duration
	DedupWindow           time.Duration
	DedupMaxWindow        time.Duration
	ConfigHistory         int
	MaxBodyCeiling        int64
	AdminAddr             string
	LogLevel              slog.Level
	LogFormat             string
	AlertsMaxPendingCount int64
	channels              map[string]*ChannelConfig

	// ScriptCheck validates a middleware script when a channel is loaded (R7.18). The main sets it to the engine's
	// compile, so a syntax error makes the channel invalid at load time; nil skips the check.
	ScriptCheck func(name string, source []byte) error `json:"-"`
}

func (c *Config) GetChannel(id string) (*ChannelConfig, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ch, ok := c.channels[id]
	return ch, ok
}

func (c *Config) ListChannels() []*ChannelConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	list := slices.Collect(maps.Values(c.channels))
	slices.SortFunc(list, func(a, b *ChannelConfig) int { return strings.Compare(a.ID, b.ID) })
	return list
}

func (c *Config) scanChannelsDir(owners map[string]string) (map[string]*ChannelConfig, map[string]error, error) {
	entries, err := os.ReadDir(c.ChannelsDir)
	if err != nil {
		return nil, nil, fmt.Errorf("ACKBIRD_CHANNELS_DIR: %w", err)
	}

	invalid := make(map[string]error)
	var loaded []*ChannelConfig
	for _, e := range entries {
		name := e.Name()
		ext := filepath.Ext(name)
		if e.IsDir() || strings.HasPrefix(name, ".") || (ext != ".yaml" && ext != ".yml") {
			continue
		}

		path := filepath.Join(c.ChannelsDir, name)
		ch, err := c.loadChannelFile(path)
		if err != nil {
			invalid[path] = err
			continue
		}
		ch.file = path
		loaded = append(loaded, ch)
	}

	valid := make(map[string]*ChannelConfig)
	holders := make(map[string]string)
	for _, ch := range loaded {
		if owners[ch.ID] == ch.file {
			valid[ch.ID] = ch
			holders[ch.ID] = ch.file
		}
	}
	for id, owner := range owners {
		if _, ok := invalid[owner]; ok {
			holders[id] = owner
		}
	}
	for _, ch := range loaded {
		if valid[ch.ID] == ch {
			continue
		}
		if holder, ok := holders[ch.ID]; ok {
			invalid[ch.file] = fmt.Errorf("%s: channel id %q already defined in %s", ch.file, ch.ID, holder)
			continue
		}
		valid[ch.ID] = ch
		holders[ch.ID] = ch.file
	}
	return valid, invalid, nil
}

func (c *ChannelConfig) File() string { return c.file }

func Load() (*Config, error) {
	configPath := strings.TrimSpace(os.Getenv("ACKBIRD_CONFIG_PATH"))
	if configPath == "" {
		configPath = defaultConfigPath
	}
	sf, err := loadServerFile(configPath)
	if err != nil {
		return nil, err
	}

	port := os.Getenv("ACKBIRD_PORT")
	if port == "" {
		port = defaultPort
	}

	dbPath := os.Getenv("ACKBIRD_DATABASE_PATH")
	if dbPath == "" {
		dbPath = defaultDatabasePath
	}

	channelsDir := os.Getenv("ACKBIRD_CHANNELS_DIR")
	if channelsDir == "" {
		channelsDir = defaultChannelsDir
	}

	middlewaresDir := os.Getenv("ACKBIRD_MIDDLEWARES_DIR")
	if middlewaresDir == "" {
		middlewaresDir = defaultMiddlewaresDir
	}

	masterKey, err := readKey("ACKBIRD_MASTER_KEY")
	if err != nil {
		return nil, err
	}
	if masterKey == nil {
		return nil, fmt.Errorf("ACKBIRD_MASTER_KEY or ACKBIRD_MASTER_KEY_FILE must be set (%s)", masterKeyHint)
	}
	previousMasterKey, err := readKey("ACKBIRD_MASTER_KEY_PREVIOUS")
	if err != nil {
		return nil, err
	}

	housekeepingInterval := defaultHousekeepingInterval

	if rawHouse := os.Getenv("ACKBIRD_HOUSEKEEPING_INTERVAL"); rawHouse != "" {
		parsedInterval, err := duration.Parse(rawHouse)
		if err != nil {
			return nil, fmt.Errorf("ACKBIRD_HOUSEKEEPING_INTERVAL: %w", err)
		}
		if parsedInterval < minHousekeepingInterval {
			return nil, fmt.Errorf("ACKBIRD_HOUSEKEEPING_INTERVAL: %s is below the minimum of %s", rawHouse, minHousekeepingInterval)
		}
		housekeepingInterval = parsedInterval
	}

	auditRetention, err := envDuration("ACKBIRD_AUDIT_RETENTION", defaultAuditRetention)
	if err != nil {
		return nil, err
	}
	if auditRetention < minAuditRetention {
		return nil, fmt.Errorf("ACKBIRD_AUDIT_RETENTION: %s is below the minimum of 1d", auditRetention)
	}

	ackedRetention, err := envDuration("ACKBIRD_RETENTION_ACKED", defaultAckedRetention)
	if err != nil {
		return nil, err
	}
	pendingRetention, err := envDuration("ACKBIRD_RETENTION_PENDING", defaultPendingRetention)
	if err != nil {
		return nil, err
	}

	dedupWindow, err := envDuration("ACKBIRD_DEDUP_WINDOW", defaultDedupWindow)
	if err != nil {
		return nil, err
	}
	dedupMaxWindow, err := envDuration("ACKBIRD_DEDUP_MAX_WINDOW", defaultDedupMaxWindow)
	if err != nil {
		return nil, err
	}
	if dedupWindow > dedupMaxWindow {
		return nil, fmt.Errorf("ACKBIRD_DEDUP_WINDOW (%s) is above ACKBIRD_DEDUP_MAX_WINDOW (%s)", dedupWindow, dedupMaxWindow)
	}

	configHistory, err := envInt("ACKBIRD_CONFIG_HISTORY", defaultConfigHistory)
	if err != nil {
		return nil, err
	}
	if configHistory < minConfigHistory || configHistory > maxConfigHistory {
		return nil, fmt.Errorf("ACKBIRD_CONFIG_HISTORY: must be between %d and %d, got %d", minConfigHistory, maxConfigHistory, configHistory)
	}

	maxBodyCeiling := int64(defaultMaxBodyCeiling)
	if rawBody := strings.TrimSpace(os.Getenv("ACKBIRD_MAX_BODY_CEILING")); rawBody != "" {
		v, err := parseMaxBodyBytes(rawBody, hardCeilingBytes)
		if err != nil {
			return nil, fmt.Errorf("ACKBIRD_MAX_BODY_CEILING: %w", err)
		}
		if v == 0 {
			return nil, errors.New("ACKBIRD_MAX_BODY_CEILING: must be greater than 0")
		}
		maxBodyCeiling = v
	}

	maxReplacements, err := envInt("ACKBIRD_STREAM_MAX_REPLACEMENTS", defaultStreamMaxReplacements)
	if err != nil {
		return nil, err
	}
	if maxReplacements < minStreamMaxReplacements {
		return nil, fmt.Errorf("ACKBIRD_STREAM_MAX_REPLACEMENTS: must be at least %d", minStreamMaxReplacements)
	}
	replacementWindow, err := envDuration("ACKBIRD_STREAM_REPLACEMENT_WINDOW", defaultStreamReplacementWindow)
	if err != nil {
		return nil, err
	}
	blockBase, err := envDuration("ACKBIRD_STREAM_BLOCK_BASE", defaultStreamBlockBase)
	if err != nil {
		return nil, err
	}
	blockMax, err := envDuration("ACKBIRD_STREAM_BLOCK_MAX", defaultStreamBlockMax)
	if err != nil {
		return nil, err
	}
	if blockBase > blockMax {
		return nil, fmt.Errorf("ACKBIRD_STREAM_BLOCK_BASE (%s) is above ACKBIRD_STREAM_BLOCK_MAX (%s)", blockBase, blockMax)
	}

	adminAddr := strings.TrimSpace(os.Getenv("ACKBIRD_ADMIN_ADDR"))
	if adminAddr != "" {
		if err := validateListenAddr(adminAddr); err != nil {
			return nil, fmt.Errorf("ACKBIRD_ADMIN_ADDR: %w", err)
		}
	}

	logLevel := defaultLogLevel
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("ACKBIRD_LOG_LEVEL"))); raw != "" {
		lvl, ok := logLevels[raw]
		if !ok {
			return nil, fmt.Errorf("ACKBIRD_LOG_LEVEL: %q must be debug, info, warn or error", raw)
		}
		logLevel = lvl
	}

	logFormat := strings.ToLower(strings.TrimSpace(os.Getenv("ACKBIRD_LOG_FORMAT")))
	switch logFormat {
	case "":
		logFormat = defaultLogFormat
	case "json", "text":
	default:
		return nil, fmt.Errorf("ACKBIRD_LOG_FORMAT: %q must be json or text", logFormat)
	}

	alertsMaxPending, err := envInt("ACKBIRD_ALERTS_MAX_PENDING_COUNT", defaultAlertsMaxPendingCount)
	if err != nil {
		return nil, err
	}
	if alertsMaxPending < minAlertsMaxPendingCount {
		return nil, fmt.Errorf("ACKBIRD_ALERTS_MAX_PENDING_COUNT: must be at least %d", minAlertsMaxPendingCount)
	}

	cfg := &Config{
		BootstrapUser:         sf.BootstrapUser,
		Port:                  port,
		DatabasePath:          dbPath,
		ChannelsDir:           channelsDir,
		MiddlewaresDir:        middlewaresDir,
		SocketPath:            SocketPath(),
		HousekeepingInterval:  housekeepingInterval,
		AuditRetention:        auditRetention,
		MasterKey:             masterKey,
		PreviousMasterKey:     previousMasterKey,
		AckedRetention:        ackedRetention,
		PendingRetention:      pendingRetention,
		DedupWindow:           dedupWindow,
		DedupMaxWindow:        dedupMaxWindow,
		ConfigHistory:         configHistory,
		MaxBodyCeiling:        maxBodyCeiling,
		AdminAddr:             adminAddr,
		LogLevel:              logLevel,
		LogFormat:             logFormat,
		AlertsMaxPendingCount: int64(alertsMaxPending),
		StreamGuard: StreamGuardConfig{
			MaxReplacements:   maxReplacements,
			ReplacementWindow: replacementWindow,
			BlockBase:         blockBase,
			BlockMax:          blockMax,
		},
		channels: make(map[string]*ChannelConfig),
	}

	return cfg, nil
}

func (c *Config) ReloadChannels() (*ReloadReport, error) {
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	// c.channels is only replaced under reloadMu, so reading it here without mu is safe.
	owners := make(map[string]string, len(c.channels))
	for id, ch := range c.channels {
		owners[id] = ch.file
	}
	scanned, invalid, scanErr := c.scanChannelsDir(owners)

	c.mu.Lock()
	defer c.mu.Unlock()

	report := &ReloadReport{Invalid: invalid, EnvMissing: make(map[string][]string)}
	next := make(map[string]*ChannelConfig, len(c.channels))

	for id, ch := range scanned {
		prev, existed := c.channels[id]
		changed := !existed || !sameContent(prev, ch)
		switch {
		case !existed:
			report.Added = append(report.Added, id)
		case changed:
			report.Updated = append(report.Updated, id)
		}
		if existed && prev.orphaned {
			report.Restored = append(report.Restored, id)
		}
		if existed && prev.Paused != ch.Paused {
			if ch.Paused {
				report.Paused = append(report.Paused, id)
			} else {
				report.Resumed = append(report.Resumed, id)
			}
		}
		if missing := ch.MissingEnv(); changed && len(missing) > 0 {
			report.EnvMissing[id] = missing
		}
		if existed {
			ch.forcedPauseAt = prev.forcedPauseAt // the database pause prevails over the file (R6.5)
		}
		next[id] = ch
	}

	for id, prev := range c.channels {
		if _, ok := next[id]; ok {
			continue
		}
		if _, ok := invalid[prev.file]; ok {
			next[id] = prev
			continue
		}
		if !prev.orphaned {
			report.Orphaned = append(report.Orphaned, id)
		}
		orphan := *prev
		orphan.orphaned = true
		next[id] = &orphan
	}

	c.channels = next
	for _, ids := range [][]string{report.Added, report.Updated, report.Orphaned, report.Restored, report.Paused, report.Resumed} {
		slices.Sort(ids)
	}
	return report, scanErr
}

// SetForcedPause records on the running channel the pause kept in the database (R6.5, R6.19); a zero time lifts it.
// The channel is replaced by a copy, never changed in place (R6.12). It reports whether the channel is loaded.
func (c *Config) SetForcedPause(id string, at time.Time) bool {
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	ch, ok := c.channels[id]
	if !ok {
		return false
	}
	paused := *ch
	paused.forcedPauseAt = at
	c.channels[id] = &paused
	return true
}

// RemoveChannel runs remove under the reload lock, so no reload can bring the channel back from a file read before
// it was deleted, and drops the channel from memory only when remove succeeds (R6.4). Requests keep running
// meanwhile: remove may read the channels (GetChannel, ListChannels) but must not reload.
func (c *Config) RemoveChannel(id string, remove func() error) error {
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	if err := remove(); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.channels, id)
	c.mu.Unlock()
	return nil
}

func sameContent(a, b *ChannelConfig) bool {
	return bytes.Equal(a.raw, b.raw) &&
		bytes.Equal(a.IngestMiddleware.source, b.IngestMiddleware.source) &&
		bytes.Equal(a.StreamMiddleware.source, b.StreamMiddleware.source)
}

// Generated by AI: reads a master key from name (value) or name+"_FILE" (path), the two being mutually
// exclusive (R2.8). Returns nil, nil when neither is set, so the caller decides whether the key is required
// (current key: required; previous key used for rotation, R2.9: optional). Errors never include key content.
func readKey(name string) ([]byte, error) {
	fileName := name + "_FILE"
	value := os.Getenv(name)
	path := os.Getenv(fileName)

	var raw, source string
	switch {
	case value != "" && path != "":
		return nil, fmt.Errorf("%s and %s are both set; use only one", name, fileName)
	case value != "":
		raw, source = value, name
	case path != "":
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", fileName, err)
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxMasterKeyFile+1))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", fileName, err)
		}
		if len(data) > maxMasterKeyFile {
			return nil, fmt.Errorf("%s: %s is larger than %d bytes; expected a base64 key", fileName, path, maxMasterKeyFile)
		}
		raw, source = string(data), fileName
	default:
		return nil, nil
	}

	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%s is empty (%s)", source, masterKeyHint)
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid base64: %w", source, err)
	}
	if len(key) != masterKeySize {
		return nil, fmt.Errorf("%s: must decode to %d bytes, got %d (%s)", source, masterKeySize, len(key), masterKeyHint)
	}
	return key, nil
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	raw := os.Getenv(key)
	if raw == "" {
		return def, nil
	}
	d, err := duration.Parse(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}

func envInt(key string, def int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not an integer", key, raw)
	}
	return n, nil
}

func validateListenAddr(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%q must be host:port, e.g. 127.0.0.1:9090", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port %q must be between 1 and 65535", port)
	}
	return nil
}

func resolveEnvRefs(env map[string]string) []string {
	var missing []string
	for k, v := range env {
		ref := envRef.FindStringSubmatch(strings.TrimSpace(v))
		if ref == nil {
			continue
		}
		val := os.Getenv(ref[1])
		if val == "" {
			missing = append(missing, ref[1])
		}
		env[k] = val
	}
	slices.Sort(missing)
	return missing
}

// SocketPath is the CLI socket (R4.17). The CLI reads it without loading the whole configuration: it needs no key.
func SocketPath() string {
	if p := os.Getenv("ACKBIRD_SOCKET_PATH"); p != "" {
		return p
	}
	return DefaultSocketPath
}
