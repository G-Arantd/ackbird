package config

import (
	"ackbird/internal/types"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

const (
	MaxReadBodySizeBytes = 25 * types.MB
	MaxReadTimeout       = 60 * time.Second
	MaxChannelNameLen    = 128
	MaxChannelFileSize   = 64 * types.KB

	HardMaxBodySize    = 500 * types.MB
	HardMaxReadTimeout = 5 * time.Minute

	MinSecretKeyLen      = 32
	MaxSecretKeyFileSize = 4 * types.KB

	DefaultChannelDir    = "./channels"
	DefaultMiddlewareDir = "./middlewares"
	DefaultDatabaseDir   = "./data/ackbird.db"
	DefaultAddr          = ":5107"
	DefaultPort          = 5107

	ChannelSyncDebounce = 200 * time.Millisecond

	DefaultAllowedMethod              = http.MethodPost
	DefaultResponseStatusCode         = http.StatusAccepted
	DefaultDisabledResponseStatusCode = http.StatusServiceUnavailable
	DefaultResponseBody               = ""
	DefaultMaxBodySizeBytes           = 1 * types.MB
	DefaultReadTimeout                = 5 * time.Second
	DefaultQueryParams                = true
	DefaultCaptureSourceIP            = true
)

var (
	DefaultAllowedMethods = []string{
		DefaultAllowedMethod,
	}

	DefaultResponseHeaders = map[string]string{
		"Content-Type": "application/json",
	}

	DefaultAllowContentTypes = []string{
		"*/*",
	}

	DefaultCaptureHeaders = []string{
		"*",
	}

	DefaultRedactHeaders = []string{
		"Authorization",
		"Cookie",
		"Set-Cookie",
		"Proxy-Authorization",
	}
)

// --- Config ---

type Config struct {
	Addr           string
	Port           int
	ChannelsDir    string
	DatabaseDir    string
	SecretKey      string `json:"-"`
	MaxBodyCeiling types.ByteSize
	MaxReadTimeout time.Duration
	mu             sync.RWMutex
	channels       map[string]*ChannelConfig
}

func (c *Config) Get(name string) (*ChannelConfig, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	channel, ok := c.channels[name]
	return channel, ok
}

func (c *Config) Set(name string, channel *ChannelConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.channels == nil {
		c.channels = make(map[string]*ChannelConfig)
	}

	c.channels[name] = channel
}

func (c *Config) Delete(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.channels, name)
}

func (c *Config) UpsertByFile(ch *ChannelConfig) error {
	if ch == nil {
		return errors.New("channel config cannot be nil")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.channels == nil {
		c.channels = make(map[string]*ChannelConfig)
	}

	if existing, ok := c.channels[ch.Name]; ok && existing.fileName != ch.fileName {
		return fmt.Errorf("channel name %q already defined in file %q", ch.Name, existing.fileName)
	}

	for name, existing := range c.channels {
		if existing.fileName == ch.fileName && name != ch.Name {
			delete(c.channels, name)
			break
		}
	}

	c.channels[ch.Name] = ch
	return nil
}

func (c *Config) DeleteByFile(fileName string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for name, ch := range c.channels {
		if ch.fileName == fileName {
			delete(c.channels, name)
			return name, true
		}
	}

	return "", false
}

func (c *Config) PrintConfig() {
	c.mu.RLock()
	defer c.mu.RUnlock()

	fmt.Println("[ackbird] Configuration")
	fmt.Printf("  %-16s %s\n", "Addr", c.Addr)
	fmt.Printf("  %-16s %d\n", "Port", c.Port)
	fmt.Printf("  %-16s %s\n", "ChannelsDir", c.ChannelsDir)
	fmt.Printf("  %-16s %s\n", "DatabaseDir", c.DatabaseDir)
	fmt.Printf("  %-16s %s (%d bytes)\n", "MaxBodyCeiling", c.MaxBodyCeiling, c.MaxBodyCeiling)
	fmt.Printf("  %-16s %s\n", "MaxReadTimeout", c.MaxReadTimeout)
}

func (c *Config) PrintChannelList() {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if len(c.channels) == 0 {
		fmt.Println("[ackbird] Channels (0 loaded)")
		return
	}

	names := make([]string, 0, len(c.channels))
	for name := range c.channels {
		names = append(names, name)
	}
	slices.Sort(names)

	fmt.Printf("[ackbird] Channels (%d loaded)\n", len(names))
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(tw, "  NAME\tENABLED\tMETHODS\tSTATUS\tMAX BODY\tTIMEOUT\tFILE")
	for _, name := range names {
		ch := c.channels[name]
		ch.mu.RLock()
		fmt.Fprintf(
			tw,
			"  %s\t%t\t%s\t%d\t%s\t%s\t%s\n",
			ch.Name,
			ch.Enabled,
			strings.Join(ch.AllowedMethods, ","),
			ch.Response.StatusCode,
			ch.Limits.MaxBodySize,
			ch.Limits.ReadTimeout,
			ch.fileName,
		)
		ch.mu.RUnlock()
	}
	_ = tw.Flush()
}

func (c *Config) PrintChannel(name string) {
	ch, ok := c.Get(name)
	if !ok {
		fmt.Printf("[ackbird] Channel %q not found\n", name)
		return
	}
	ch.Print()
}

func (c *Config) channelLimits() (types.ByteSize, time.Duration) {
	maxBody := c.MaxBodyCeiling
	if maxBody <= 0 {
		maxBody = MaxReadBodySizeBytes
	}

	maxTimeout := c.MaxReadTimeout
	if maxTimeout <= 0 {
		maxTimeout = MaxReadTimeout
	}

	return maxBody, maxTimeout
}

func LoadConfig() (*Config, error) {
	var errs []error

	addr, port, err := resolveListenAddr()
	if err != nil {
		errs = append(errs, err)
	}

	maxBody, err := envByteSize("ACKBIRD_MAX_BODY_CEILING", MaxReadBodySizeBytes)
	if err != nil {
		errs = append(errs, err)
	} else if maxBody > HardMaxBodySize {
		errs = append(errs, fmt.Errorf("ACKBIRD_MAX_BODY_CEILING exceeds hard ceiling of %s, got %s", types.ByteSize(HardMaxBodySize), maxBody))
	}

	maxTimeout, err := envDuration("ACKBIRD_MAX_READ_TIMEOUT", MaxReadTimeout)
	if err != nil {
		errs = append(errs, err)
	} else if maxTimeout > HardMaxReadTimeout {
		errs = append(errs, fmt.Errorf("ACKBIRD_MAX_READ_TIMEOUT exceeds hard ceiling of %s, got %s", HardMaxReadTimeout, maxTimeout))
	}

	secretKey, err := envSecret("ACKBIRD_SECRET_KEY", MinSecretKeyLen)
	if err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	return &Config{
		Addr:           addr,
		Port:           port,
		ChannelsDir:    envString("ACKBIRD_CHANNELS_DIR", DefaultChannelDir),
		DatabaseDir:    envString("ACKBIRD_DATABASE_PATH", DefaultDatabaseDir),
		SecretKey:      secretKey,
		MaxBodyCeiling: maxBody,
		MaxReadTimeout: maxTimeout,
		channels:       make(map[string]*ChannelConfig),
	}, nil
}

// --- Functions ---

func resolveListenAddr() (string, int, error) {
	if rawAddr := strings.TrimSpace(os.Getenv("ACKBIRD_ADDR")); rawAddr != "" {
		_, portStr, err := net.SplitHostPort(rawAddr)
		if err != nil {
			return "", 0, fmt.Errorf("invalid ACKBIRD_ADDR %q: expected host:port or :port (e.g. 127.0.0.1:5107 or :5107)", rawAddr)
		}
		port, err := parsePort(portStr)
		if err != nil {
			return "", 0, fmt.Errorf("invalid ACKBIRD_ADDR %q: %w", rawAddr, err)
		}
		return rawAddr, port, nil
	}

	if rawPort := strings.TrimSpace(os.Getenv("ACKBIRD_PORT")); rawPort != "" {
		portStr := strings.TrimPrefix(rawPort, ":")
		port, err := parsePort(portStr)
		if err != nil {
			return "", 0, fmt.Errorf("invalid ACKBIRD_PORT %q: %w", rawPort, err)
		}
		return fmt.Sprintf(":%d", port), port, nil
	}

	return DefaultAddr, DefaultPort, nil
}

func parsePort(raw string) (int, error) {
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("port must be a number between 1 and 65535")
	}
	return port, nil
}

func envString(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envSecret(name string, minLen int) (string, error) {
	fileEnv := name + "_FILE"
	val := strings.TrimSpace(os.Getenv(name))
	filePath := strings.TrimSpace(os.Getenv(fileEnv))

	var secret, source string
	switch {
	case val != "" && filePath != "":
		return "", fmt.Errorf("%s and %s are mutually exclusive; set only one", name, fileEnv)
	case val != "":
		secret, source = val, name
	case filePath != "":
		f, err := os.Open(filePath)
		if err != nil {
			return "", fmt.Errorf("%s: %w", fileEnv, err)
		}
		defer f.Close()

		data, err := io.ReadAll(io.LimitReader(f, MaxSecretKeyFileSize+1))
		if err != nil {
			return "", fmt.Errorf("%s: %w", fileEnv, err)
		}
		if len(data) > MaxSecretKeyFileSize {
			return "", fmt.Errorf("%s exceeds max file size of %s", fileEnv, types.ByteSize(MaxSecretKeyFileSize))
		}

		secret, source = strings.TrimSpace(string(data)), fileEnv
		if secret == "" {
			return "", fmt.Errorf("%s file is empty", fileEnv)
		}
	default:
		return "", fmt.Errorf("%s or %s must be set", name, fileEnv)
	}

	if len(secret) < minLen {
		return "", fmt.Errorf("%s must be at least %d characters", source, minLen)
	}

	return secret, nil
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s (%q): %w", key, raw, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be greater than zero, got %q", key, raw)
	}
	return d, nil
}

func envByteSize(key string, fallback types.ByteSize) (types.ByteSize, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	size, err := types.ParseByteSize(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", key, err)
	}
	if size <= 0 {
		return 0, fmt.Errorf("%s must be greater than zero", key)
	}
	return size, nil
}
