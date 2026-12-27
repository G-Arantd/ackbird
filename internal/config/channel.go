package config

import (
	"ackbird/internal/types"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.yaml.in/yaml/v4"
)

// --- ChannelConfig ---

type ChannelConfig struct {
	mu             sync.RWMutex
	fileName       string
	Enabled        bool       `yaml:"enabled"`
	Name           string     `yaml:"name"`
	AllowedMethods []string   `yaml:"allowed_methods"`
	Response       ResponseCh `yaml:"response"`
	Limits         LimitsCh   `yaml:"limits"`
	Capture        CaptureCh  `yaml:"capture"`
}

func (c *ChannelConfig) Validate(maxBody types.ByteSize, maxReadTimeout time.Duration) error {
	if c == nil {
		return errors.New("channel config cannot be nil")
	}

	if strings.TrimSpace(c.Name) == "" {
		return errors.New("channel name is required")
	}
	if len(c.Name) > MaxChannelNameLen {
		return fmt.Errorf("channel name exceeds max length of %d characters", MaxChannelNameLen)
	}
	if !isValidChannelName(c.Name) {
		return fmt.Errorf("invalid channel name %q: only ASCII letters, digits, '-' and '_' are allowed", c.Name)
	}

	if c.AllowedMethods == nil {
		c.AllowedMethods = slices.Clone(DefaultAllowedMethods)
	} else if len(c.AllowedMethods) == 0 {
		return errors.New("allowed_methods cannot be empty")
	}

	seenMethods := make(map[string]struct{}, len(c.AllowedMethods))
	for i, m := range c.AllowedMethods {
		method := strings.ToUpper(strings.TrimSpace(m))
		if !isAllowedMethod(method) {
			return fmt.Errorf("invalid allowed_methods[%d]: %q", i, m)
		}
		if _, exists := seenMethods[method]; exists {
			return fmt.Errorf("duplicate allowed_methods entry: %q", method)
		}
		seenMethods[method] = struct{}{}
		c.AllowedMethods[i] = method
	}

	if err := c.Response.Validate(); err != nil {
		return fmt.Errorf("invalid response config: %w", err)
	}

	if err := c.Limits.Validate(maxBody, maxReadTimeout); err != nil {
		return fmt.Errorf("invalid limits config: %w", err)
	}

	if err := c.Capture.Validate(); err != nil {
		return fmt.Errorf("invalid capture config: %w", err)
	}

	return nil
}

func (c *ChannelConfig) Print() {
	if c == nil {
		fmt.Println("[ackbird] Channel is nil")
		return
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	queryParams := "<nil>"
	if c.Capture.QueryParams != nil {
		queryParams = strconv.FormatBool(*c.Capture.QueryParams)
	}

	captureHeaders := "(none)"
	if len(c.Capture.Headers) > 0 {
		captureHeaders = strings.Join(c.Capture.Headers, ", ")
	}

	fmt.Printf("[ackbird] Channel: %s\n", c.Name)
	fmt.Printf("  %-16s %s\n", "File", c.fileName)
	fmt.Printf("  %-16s %t\n", "Enabled", c.Enabled)
	fmt.Printf("  %-16s %s\n", "AllowedMethods", strings.Join(c.AllowedMethods, ", "))
	fmt.Printf("  %-16s status=%d body=%q\n", "Response", c.Response.StatusCode, c.Response.Body)
	if len(c.Response.Headers) > 0 {
		keys := make([]string, 0, len(c.Response.Headers))
		for k := range c.Response.Headers {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fmt.Printf("    %-14s %s: %s\n", "Header", k, c.Response.Headers[k])
		}
	}
	fmt.Printf("  %-16s max_body_size=%s (%d bytes) read_timeout=%s\n",
		"Limits", c.Limits.MaxBodySize, c.Limits.MaxBodySize, c.Limits.ReadTimeout)
	fmt.Printf("  %-16s query_params=%s\n", "Capture", queryParams)
	fmt.Printf("    %-14s %s\n", "Headers", captureHeaders)
	fmt.Printf("    %-14s %s\n", "Redact", strings.Join(c.Capture.Redact, ", "))
}

func LoadChannels(cfg *Config) error {
	if cfg == nil {
		return errors.New("config cannot be nil")
	}

	channelsDir := strings.TrimSpace(cfg.ChannelsDir)
	if channelsDir == "" {
		channelsDir = DefaultChannelDir
	}

	maxBody, maxTimeout := cfg.channelLimits()

	entries, err := os.ReadDir(channelsDir)
	if err != nil {
		return fmt.Errorf("read channels directory %q: %w", channelsDir, err)
	}

	loaded := make(map[string]*ChannelConfig)
	sources := make(map[string]string)
	var errs []error

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		if !matchesYAML(entry.Name()) {
			continue
		}

		fullPath := filepath.Join(channelsDir, entry.Name())

		ch, err := readFileChannel(fullPath, maxBody, maxTimeout)
		if err != nil {
			errs = append(errs, fmt.Errorf("channel file %q: %w", fullPath, err))
			continue
		}

		if prevPath, exists := sources[ch.Name]; exists {
			errs = append(errs, fmt.Errorf("duplicate channel name %q in %q (already defined in %q)", ch.Name, fullPath, prevPath))
			continue
		}

		sources[ch.Name] = fullPath
		loaded[ch.Name] = ch
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	for name, ch := range loaded {
		cfg.Set(name, ch)
	}

	return nil
}

func SyncChannels(ctx context.Context, cfg *Config) error {
	if cfg == nil {
		return errors.New("config cannot be nil")
	}

	channelsDir := strings.TrimSpace(cfg.ChannelsDir)
	if channelsDir == "" {
		channelsDir = DefaultChannelDir
	}

	info, err := os.Stat(channelsDir)
	if err != nil {
		return fmt.Errorf("stat channels directory %q: %w", channelsDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("channels path %q is not a directory", channelsDir)
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("create fsnotify watcher: %w", err)
	}
	defer watcher.Close()

	if err := watcher.Add(channelsDir); err != nil {
		return fmt.Errorf("watch channels directory %q: %w", channelsDir, err)
	}

	type pendingEvent struct {
		fileName string
		event    fsnotify.Event
		seq      uint64
	}

	loopCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var seq uint64
	timers := make(map[string]*time.Timer)
	latestSeq := make(map[string]uint64)
	ready := make(chan pendingEvent, 16)
	defer func() {
		for _, t := range timers {
			t.Stop()
		}
	}()

	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return errors.New("channels watcher events channel closed unexpectedly")
			}

			fileName := filepath.Base(event.Name)
			if !isRelevantChannelEvent(fileName, event) {
				continue
			}

			if prev, exists := timers[fileName]; exists {
				prev.Stop()
			}

			seq++
			currentSeq := seq
			latestSeq[fileName] = currentSeq
			ev := event
			timers[fileName] = time.AfterFunc(ChannelSyncDebounce, func() {
				select {
				case ready <- pendingEvent{fileName: fileName, event: ev, seq: currentSeq}:
				case <-loopCtx.Done():
				}
			})

		case p := <-ready:
			if latestSeq[p.fileName] != p.seq {
				continue
			}
			delete(timers, p.fileName)
			delete(latestSeq, p.fileName)
			syncChannel(cfg, p.event)

		case err, ok := <-watcher.Errors:
			if !ok {
				return errors.New("channels watcher errors channel closed unexpectedly")
			}
			log.Printf("channels watcher error: %v", err)

		case <-ctx.Done():
			log.Printf("stopping channels watcher: %v", ctx.Err())
			return nil
		}
	}
}

func syncChannel(cfg *Config, event fsnotify.Event) {
	fileName := filepath.Base(event.Name)
	if !isRelevantChannelEvent(fileName, event) {
		return
	}

	if _, err := os.Stat(event.Name); errors.Is(err, os.ErrNotExist) {
		if name, removed := cfg.DeleteByFile(fileName); removed {
			log.Printf("channel %q removed (file %q)", name, fileName)
		}
		return
	}

	maxBody, maxTimeout := cfg.channelLimits()
	ch, err := readFileChannel(event.Name, maxBody, maxTimeout)
	if err != nil {
		log.Printf("failed to reload channel file %q: %v (keeping previous version)", fileName, err)
		return
	}

	if err := cfg.UpsertByFile(ch); err != nil {
		log.Printf("failed to register channel from %q: %v (keeping previous version)", fileName, err)
		return
	}

	log.Printf("channel %q synced (file %q)", ch.Name, fileName)
}

func readFileChannel(path string, maxBody types.ByteSize, maxReadTimeout time.Duration) (*ChannelConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, MaxChannelFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("channel file is empty")
	}
	if len(raw) > MaxChannelFileSize {
		return nil, fmt.Errorf("channel file exceeds max size of %s", types.ByteSize(MaxChannelFileSize))
	}

	var ch ChannelConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	if err := dec.Decode(&ch); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("channel file is empty")
		}
		return nil, fmt.Errorf("decode yaml: %w", err)
	}

	ch.fileName = filepath.Base(path)

	if err := ch.Validate(maxBody, maxReadTimeout); err != nil {
		return nil, fmt.Errorf("validate channel: %w", err)
	}

	return &ch, nil
}

// --- ResponseCh ---

type ResponseCh struct {
	StatusCode int               `yaml:"status_code"`
	Headers    map[string]string `yaml:"headers"`
	Body       string            `yaml:"body"`
}

func (r *ResponseCh) Validate() error {
	if r.StatusCode == 0 {
		r.StatusCode = DefaultResponseStatusCode
	}
	if !isStatusCode(r.StatusCode) {
		return fmt.Errorf("unsupported status_code: %d", r.StatusCode)
	}

	if r.StatusCode == http.StatusNoContent {
		if r.Body != "" {
			return errors.New("status_code 204 (No Content) cannot have a response body")
		}
	} else if r.Body == "" {
		r.Body = DefaultResponseBody
	}

	if r.Headers == nil && r.StatusCode != http.StatusNoContent {
		r.Headers = maps.Clone(DefaultResponseHeaders)
	}

	if len(r.Headers) > 0 {
		normalized := make(map[string]string, len(r.Headers))
		for k, v := range r.Headers {
			if !isValidHeaderName(k) {
				return fmt.Errorf("invalid response header name: %q", k)
			}

			canonical := http.CanonicalHeaderKey(k)
			if isForbiddenResponseHeader(canonical) {
				return fmt.Errorf("forbidden response header: %q", canonical)
			}
			if _, exists := normalized[canonical]; exists {
				return fmt.Errorf("duplicate response header: %q", canonical)
			}
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("empty value for response header %q", canonical)
			}
			if !isValidHeaderValue(v) {
				return fmt.Errorf("invalid value for response header %q", canonical)
			}

			normalized[canonical] = v
		}
		r.Headers = normalized
	}

	return nil
}

// --- LimitsCh ---

type LimitsCh struct {
	MaxBodySize types.ByteSize `yaml:"max_body_size"`
	ReadTimeout time.Duration  `yaml:"read_timeout"`
}

func (l *LimitsCh) Validate(maxBody types.ByteSize, maxReadTimeout time.Duration) error {
	if maxBody <= 0 {
		maxBody = MaxReadBodySizeBytes
	}
	if maxReadTimeout <= 0 {
		maxReadTimeout = MaxReadTimeout
	}

	if l.MaxBodySize == 0 {
		l.MaxBodySize = min(types.ByteSize(DefaultMaxBodySizeBytes), maxBody)
	}

	if l.MaxBodySize < 0 || l.MaxBodySize > maxBody {
		return fmt.Errorf(
			"max_body_size must be between 1B and %s (%d bytes), got %s (%d bytes)",
			maxBody,
			maxBody,
			l.MaxBodySize,
			l.MaxBodySize,
		)
	}

	if l.ReadTimeout == 0 {
		l.ReadTimeout = min(DefaultReadTimeout, maxReadTimeout)
	}

	if l.ReadTimeout < 0 || l.ReadTimeout > maxReadTimeout {
		return fmt.Errorf("read_timeout must be positive and at most %s, got %s", maxReadTimeout, l.ReadTimeout)
	}

	return nil
}

// --- CaptureCh ---

type CaptureCh struct {
	Headers     []string `yaml:"headers"`
	Redact      []string `yaml:"redact"`
	QueryParams *bool    `yaml:"query_params"`
}

func (c *CaptureCh) Validate() error {
	if c.Headers == nil {
		c.Headers = slices.Clone(DefaultCaptureHeaders)
	}

	seenHeaders := make(map[string]struct{}, len(c.Headers))
	for i, h := range c.Headers {
		if strings.TrimSpace(h) == "" {
			return fmt.Errorf("capture.headers[%d] cannot be empty", i)
		}
		if h == "*" {
			if len(c.Headers) > 1 {
				return errors.New(`capture.headers wildcard "*" cannot be combined with other headers`)
			}
			continue
		}
		if !isValidHeaderName(h) {
			return fmt.Errorf("invalid capture.headers[%d]: %q", i, h)
		}

		canonical := http.CanonicalHeaderKey(h)
		if _, exists := seenHeaders[canonical]; exists {
			return fmt.Errorf("duplicate capture.headers entry: %q", canonical)
		}
		seenHeaders[canonical] = struct{}{}
		c.Headers[i] = canonical
	}

	if len(c.Redact) == 0 {
		c.Redact = slices.Clone(DefaultRedactHeaders)
	}

	seenRedact := make(map[string]struct{}, len(c.Redact))
	for i, h := range c.Redact {
		if strings.TrimSpace(h) == "" {
			return fmt.Errorf("capture.redact[%d] cannot be empty", i)
		}
		if strings.TrimSpace(h) == "*" {
			return errors.New(`capture.redact does not allow wildcard "*"`)
		}
		if !isValidHeaderName(h) {
			return fmt.Errorf("invalid capture.redact[%d]: %q", i, h)
		}

		canonical := http.CanonicalHeaderKey(h)
		if _, exists := seenRedact[canonical]; exists {
			return fmt.Errorf("duplicate capture.redact entry: %q", canonical)
		}
		seenRedact[canonical] = struct{}{}
		c.Redact[i] = canonical
	}

	if c.QueryParams == nil {
		v := DefaultQueryParams
		c.QueryParams = &v
	}

	return nil
}

// --- Functions ---

func matchesYAML(name string) bool {
	if strings.HasPrefix(name, ".") {
		return false
	}
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")
}

func isValidChannelName(name string) bool {
	for i := 0; i < len(name); i++ {
		b := name[i]
		isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		isDigit := b >= '0' && b <= '9'
		if !isAlpha && !isDigit && b != '-' && b != '_' {
			return false
		}
	}
	return true
}

func isAllowedMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isStatusCode(status int) bool {
	switch status {
	case http.StatusOK, http.StatusCreated, http.StatusAccepted, http.StatusNoContent:
		return true
	default:
		return false
	}
}

func isValidHeaderName(name string) bool {
	if name == "" {
		return false
	}

	for i := 0; i < len(name); i++ {
		b := name[i]
		isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		isDigit := b >= '0' && b <= '9'
		if isAlpha || isDigit {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}

	return true
}

func isValidHeaderValue(val string) bool {
	for i := 0; i < len(val); i++ {
		b := val[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return false
		}
	}
	return true
}

func isForbiddenResponseHeader(canonical string) bool {
	switch canonical {
	case "Connection",
		"Content-Length",
		"Host",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade":
		return true
	default:
		return false
	}
}

func isRelevantChannelEvent(fileName string, event fsnotify.Event) bool {
	if !matchesYAML(fileName) {
		return false
	}

	return event.Has(fsnotify.Create) || event.Has(fsnotify.Write) ||
		event.Has(fsnotify.Remove) || event.Has(fsnotify.Rename)
}
