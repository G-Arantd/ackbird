package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/G-Arantd/ackbird/internal/util/duration"
	"go.yaml.in/yaml/v3"
)

var sizeRegex = regexp.MustCompile(`^(\d+)\s*(B|KB|MB)?$`)

const (
	KB = 1 << 10
	MB = 1 << 20

	defaultBodyBytes int64 = 1 * 1024 * 1024

	defaultMiddlewareTimeout = 3 * time.Second
	maxMiddlewareTimeout     = 30 * time.Second
	maxScriptFileSize        = 256 * KB

	maxChannelFileSize = 64 * KB
)

type HTTPConfig struct {
	AllowedMethods []string `yaml:"allowed_methods" json:"allowed_methods"`
	SuccessStatus  int      `yaml:"success_status" json:"success_status"`
	SuccessBody    string   `yaml:"success_body" json:"success_body"`
	MaxBodySize    string   `yaml:"max_body_size" json:"max_body_size"`
}

var ingestMethods = map[string]bool{http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true}

func (h *HTTPConfig) resolve(channelID string) error {
	if len(h.AllowedMethods) == 0 {
		h.AllowedMethods = []string{http.MethodPost}
	}
	for _, m := range h.AllowedMethods {
		if !ingestMethods[m] {
			return fmt.Errorf("channel %q http.allowed_methods: %q is not allowed (use POST, PUT or PATCH)", channelID, m)
		}
	}

	if h.SuccessStatus == 0 {
		h.SuccessStatus = http.StatusOK
	}
	if h.SuccessStatus < 200 || h.SuccessStatus > 299 {
		return fmt.Errorf("channel %q http.success_status: %d must be 2xx", channelID, h.SuccessStatus)
	}

	if h.SuccessStatus == http.StatusNoContent {
		if h.SuccessBody != "" {
			return fmt.Errorf("channel %q http.success_body: must be empty with success_status 204", channelID)
		}
		return nil
	}
	if h.SuccessBody == "" {
		h.SuccessBody = `{"status":"ok"}`
	}
	return nil
}

type HTTPFetchConfig struct {
	Enabled         bool `yaml:"enabled" json:"enabled"`
	AllowPrivateNet bool `yaml:"allow_private_net" json:"allow_private_net"`
}

type MiddlewareConfig struct {
	Script  string            `yaml:"script" json:"script"`
	Timeout string            `yaml:"timeout" json:"timeout"`
	Env     map[string]string `yaml:"env" json:"-"`
	timeout time.Duration
	source  []byte
}

func (m *MiddlewareConfig) resolveTimeout(channelID, key string) error {
	m.timeout = defaultMiddlewareTimeout
	if m.Timeout == "" {
		return nil
	}
	d, err := duration.Parse(m.Timeout)
	if err != nil {
		return fmt.Errorf("channel %q %s.timeout: %w", channelID, key, err)
	}
	if d > maxMiddlewareTimeout {
		return fmt.Errorf("channel %q %s.timeout: must be at most %s", channelID, key, maxMiddlewareTimeout)
	}
	m.timeout = d
	return nil
}

func (m *MiddlewareConfig) TimeoutDuration() time.Duration { return m.timeout }

// scriptReader returns the content of a script by its path relative to ACKBIRD_MIDDLEWARES_DIR. Channels read from
// disk use the folder (confined by os.Root); orphans rebuilt from the database use the stored version.
type scriptReader func(path string) ([]byte, error)

func (m *MiddlewareConfig) loadSource(read scriptReader, channelID, key string) error {
	src, err := read(m.Script)
	if err != nil {
		return fmt.Errorf("channel %q %s.script: %w", channelID, key, err)
	}
	if len(src) > maxScriptFileSize {
		return fmt.Errorf("channel %q %s.script: file exceeds %d KB", channelID, key, maxScriptFileSize/KB)
	}
	m.source = src
	return nil
}

func (m *MiddlewareConfig) Source() []byte { return m.source }

type CORSConfig struct {
	AllowedOrigins []string `yaml:"allowed_origins" json:"allowed_origins"`
	AllowedHeaders []string `yaml:"allowed_headers" json:"allowed_headers"`
}

func (c *CORSConfig) validate(channelID string) error {
	for _, o := range c.AllowedOrigins {
		if o == "*" {
			if len(c.AllowedOrigins) > 1 {
				return fmt.Errorf("channel %q cors.allowed_origins: \"*\" must be the only entry", channelID)
			}
			continue
		}
		u, err := url.Parse(o)
		if err != nil || o != strings.ToLower(o) || (u.Scheme != "http" && u.Scheme != "https") ||
			u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return fmt.Errorf("channel %q cors.allowed_origins: %q must be an origin like https://app.example.com", channelID, o)
		}
	}
	return nil
}

type AlertsConfig struct {
	MaxPendingCount int64 `yaml:"max_pending_count" json:"max_pending_count"`
}

func (a *AlertsConfig) resolve(channelID string, def int64) error {
	if a.MaxPendingCount < 0 {
		return fmt.Errorf("channel %q alerts.max_pending_count: must be at least 1", channelID)
	}
	if a.MaxPendingCount == 0 {
		a.MaxPendingCount = def
	}
	return nil
}

type PendingRetention struct {
	After time.Duration
	Never bool
}

type RetentionConfig struct {
	Acked   string `yaml:"acked" json:"acked"`
	Pending string `yaml:"pending" json:"pending"`
}

type ChannelConfig struct {
	ID               string           `yaml:"id" json:"id"`
	Name             string           `yaml:"name" json:"name"`
	Paused           bool             `yaml:"paused" json:"paused"`
	HTTP             HTTPConfig       `yaml:"http" json:"http"`
	HTTPFetch        HTTPFetchConfig  `yaml:"http_fetch" json:"http_fetch"`
	CORS             CORSConfig       `yaml:"cors" json:"cors"`
	Alerts           AlertsConfig     `yaml:"alerts" json:"alerts"`
	IngestMiddleware MiddlewareConfig `yaml:"ingest_middleware" json:"ingest_middleware"`
	StreamMiddleware MiddlewareConfig `yaml:"stream_middleware" json:"stream_middleware"`
	Retention        RetentionConfig  `yaml:"retention" json:"retention"`
	file             string
	raw              []byte
	missingEnv       []string
	ackedRetention   time.Duration
	pendingRetention PendingRetention
	maxBodyBytes     int64
	orphaned         bool
	forcedPauseAt    time.Time // pause kept in the database by a failed delete (R6.5); zero when none
}

func (c *ChannelConfig) Orphaned() bool { return c.orphaned }

// IsPaused tells whether the channel refuses traffic: paused in its YAML or by the database (R6.19). It is the only
// pause check of the api, so the database pause can never be bypassed by a YAML without paused.
func (c *ChannelConfig) IsPaused() bool { return c.Paused || !c.forcedPauseAt.IsZero() }

// ForcedPauseAt is when a failed delete paused the channel (R6.5); zero when it is not.
func (c *ChannelConfig) ForcedPauseAt() time.Time { return c.forcedPauseAt }

var channelIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ValidID tells whether an id has the channel id format (R6.9); user names follow it too (R4.19).
func ValidID(id string) bool { return channelIDPattern.MatchString(id) }

func (c *ChannelConfig) validate() error {
	if !channelIDPattern.MatchString(c.ID) {
		return fmt.Errorf("channel id %q: use 1-64 lowercase letters, digits, '-' or '_', starting with a letter or digit", c.ID)
	}
	if err := validateScriptPath(c.ID, "ingest_middleware.script", c.IngestMiddleware.Script); err != nil {
		return err
	}
	if err := validateScriptPath(c.ID, "stream_middleware.script", c.StreamMiddleware.Script); err != nil {
		return err
	}
	if c.HTTPFetch.AllowPrivateNet && !c.HTTPFetch.Enabled {
		return fmt.Errorf("channel %q: http_fetch.allow_private_net requires http_fetch.enabled: true", c.ID)
	}
	return nil
}

func (c *ChannelConfig) resolveMaxBody(ceilingBytes int64) error {
	v, err := parseMaxBodyBytes(c.HTTP.MaxBodySize, ceilingBytes)
	if err != nil {
		return fmt.Errorf("channel %q http.max_body_size: %w", c.ID, err)
	}
	if v == 0 {
		return fmt.Errorf("channel %q http.max_body_size: must be greater than zero", c.ID)
	}
	c.maxBodyBytes = v
	return nil
}

func (c *ChannelConfig) resolveRetention(defAcked, defPending time.Duration) error {
	c.ackedRetention = defAcked
	if raw := strings.TrimSpace(c.Retention.Acked); raw != "" {
		d, err := duration.Parse(raw)
		if err != nil {
			return fmt.Errorf("channel %q retention.acked: %w", c.ID, err)
		}
		c.ackedRetention = d
	}

	c.pendingRetention = PendingRetention{After: defPending}
	switch raw := strings.TrimSpace(c.Retention.Pending); raw {
	case "":
	case "never":
		c.pendingRetention = PendingRetention{Never: true}
	default:
		d, err := duration.Parse(raw)
		if err != nil {
			return fmt.Errorf("channel %q retention.pending: %w", c.ID, err)
		}
		c.pendingRetention = PendingRetention{After: d}
	}
	return nil
}

func (c *ChannelConfig) AckedRetention() time.Duration      { return c.ackedRetention }
func (c *ChannelConfig) PendingRetention() PendingRetention { return c.pendingRetention }

func (c *Config) loadChannelFile(path string) (*ChannelConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxChannelFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	root, err := os.OpenRoot(c.MiddlewaresDir)
	if err != nil {
		return nil, fmt.Errorf("%s: ACKBIRD_MIDDLEWARES_DIR: %w", path, err)
	}
	defer root.Close()

	ch, err := c.buildChannel(raw, func(script string) ([]byte, error) { return readScript(root, script) })
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ch, nil
}

// SeedChannel is the latest stored version of a channel, handed to the config at boot.
type SeedChannel struct {
	ID       string
	YAMLName string            // file name inside ACKBIRD_CHANNELS_DIR (R6.13)
	YAML     []byte            // as written, ${NAME} unexpanded
	Scripts  map[string][]byte // script path -> content of the stored version
	Orphaned bool              // R6.14
	// ForcedPauseAt is the pause kept in the database (R6.5); zero when none.
	ForcedPauseAt time.Time
}

// SeedChannels sets the channels stored in the database as the starting state, before the first ReloadChannels, so
// the boot follows the same rules as a reload (previous version kept for an invalid file, orphans, current owner).
// A stored version that no longer passes validation is left out and reported by channel id (R6.15).
func (c *Config) SeedChannels(seeds []SeedChannel) (map[string]error, error) {
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.channels) > 0 {
		return nil, errors.New("channels already loaded: SeedChannels must run before the first reload")
	}

	invalid := make(map[string]error)
	seeded := make(map[string]*ChannelConfig, len(seeds))
	for _, sd := range seeds {
		ch, err := c.channelFromBytes(sd.YAML, sd.Scripts)
		if err != nil {
			invalid[sd.ID] = err
			continue
		}
		if ch.ID != sd.ID {
			invalid[sd.ID] = fmt.Errorf("stored YAML declares id %q", ch.ID)
			continue
		}
		ch.file = filepath.Join(c.ChannelsDir, sd.YAMLName)
		ch.orphaned = sd.Orphaned
		ch.forcedPauseAt = sd.ForcedPauseAt
		seeded[ch.ID] = ch
	}
	c.channels = seeded
	return invalid, nil
}

// channelFromBytes builds a channel from a stored version with the same validation as a channel read from disk.
// Scripts come only from the stored version, never from the folder: mixing a stored YAML with a current script
// would run a combination that was never validated.
func (c *Config) channelFromBytes(raw []byte, scripts map[string][]byte) (*ChannelConfig, error) {
	return c.buildChannel(raw, func(script string) ([]byte, error) {
		src, ok := scripts[script]
		if !ok {
			return nil, fmt.Errorf("%q is not part of the stored version: %w", script, fs.ErrNotExist)
		}
		return src, nil
	})
}

func (c *Config) buildChannel(raw []byte, read scriptReader) (*ChannelConfig, error) {
	if len(raw) > maxChannelFileSize {
		return nil, fmt.Errorf("file exceeds %d KB", maxChannelFileSize/KB)
	}

	var ch ChannelConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&ch); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty")
		}
		return nil, err
	}

	if err := ch.resolve(c, read); err != nil {
		return nil, err
	}
	ch.raw = raw
	return &ch, nil
}

func readScript(root *os.Root, script string) ([]byte, error) {
	f, err := root.Open(script)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxScriptFileSize+1))
}

func (ch *ChannelConfig) resolve(c *Config, read scriptReader) error {
	if err := ch.validate(); err != nil {
		return err
	}
	if err := ch.HTTP.resolve(ch.ID); err != nil {
		return err
	}
	if err := ch.CORS.validate(ch.ID); err != nil {
		return err
	}
	if err := ch.Alerts.resolve(ch.ID, c.AlertsMaxPendingCount); err != nil {
		return err
	}
	if err := ch.resolveRetention(c.AckedRetention, c.PendingRetention); err != nil {
		return err
	}
	if err := ch.IngestMiddleware.resolveTimeout(ch.ID, "ingest_middleware"); err != nil {
		return err
	}
	if err := ch.StreamMiddleware.resolveTimeout(ch.ID, "stream_middleware"); err != nil {
		return err
	}
	if err := ch.resolveMaxBody(c.MaxBodyCeiling); err != nil {
		return err
	}

	if err := ch.IngestMiddleware.loadSource(read, ch.ID, "ingest_middleware"); err != nil {
		return err
	}
	if err := ch.StreamMiddleware.loadSource(read, ch.ID, "stream_middleware"); err != nil {
		return err
	}
	if c.ScriptCheck != nil {
		for _, m := range []struct {
			key string
			src []byte
		}{{"ingest_middleware", ch.IngestMiddleware.source}, {"stream_middleware", ch.StreamMiddleware.source}} {
			if err := c.ScriptCheck(ch.ID+"/"+m.key, m.src); err != nil {
				return fmt.Errorf("channel %q %s.script: %w", ch.ID, m.key, err)
			}
		}
	}

	missing := append(resolveEnvRefs(ch.IngestMiddleware.Env), resolveEnvRefs(ch.StreamMiddleware.Env)...)
	slices.Sort(missing)
	ch.missingEnv = slices.Compact(missing)
	return nil
}

func (c *ChannelConfig) Raw() []byte          { return c.raw }
func (c *ChannelConfig) MissingEnv() []string { return c.missingEnv }
func (c *ChannelConfig) MaxBodyBytes() int64  { return c.maxBodyBytes }

func validateScriptPath(id, key, script string) error {
	if script == "" {
		return fmt.Errorf("channel %q: %s is required", id, key)
	}
	if !filepath.IsLocal(script) || filepath.Ext(script) != ".js" {
		return fmt.Errorf("channel %q: %s %q must be a .js file inside ACKBIRD_MIDDLEWARES_DIR (no absolute path or '..')", id, key, script)
	}
	return nil
}

func parseMaxBodyBytes(sizeStr string, ceilingBytes int64) (int64, error) {
	str := strings.TrimSpace(strings.ToUpper(sizeStr))

	if str == "" {
		return defaultBodyBytes, nil
	}

	if ceilingBytes <= 0 || ceilingBytes > hardCeilingBytes {
		ceilingBytes = hardCeilingBytes
	}

	matches := sizeRegex.FindStringSubmatch(str)
	if len(matches) < 2 {
		return 0, fmt.Errorf("unreadable body size format: %q", sizeStr)
	}

	val, err := strconv.ParseInt(matches[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid numeric value or parser overflow: %w", err)
	}

	if val < 0 {
		return 0, errors.New("body size cannot be negative")
	}

	unit := "B"
	if len(matches) >= 3 && matches[2] != "" {
		unit = matches[2]
	}

	var multiplier int64
	switch unit {
	case "B":
		multiplier = 1
	case "KB":
		multiplier = 1024
	case "MB":
		multiplier = 1024 * 1024
	default:
		return 0, fmt.Errorf("unsupported unit: %q (allowed: B, KB, MB)", unit)
	}

	if val > ceilingBytes/multiplier {
		return 0, fmt.Errorf("value %s exceeds maximum allowed ceiling of %d bytes", sizeStr, ceilingBytes)
	}

	return val * multiplier, nil
}
