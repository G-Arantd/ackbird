package config

import (
	"ackbird/internal/types"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestChannelConfig_Validate_Defaults(t *testing.T) {
	t.Run("minimal channel receives all expected defaults", func(t *testing.T) {
		ch := &ChannelConfig{Name: "stripe"}
		if err := ch.Validate(0, 0); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}

		if !slices.Equal(ch.AllowedMethods, DefaultAllowedMethods) {
			t.Errorf("AllowedMethods = %v, want %v", ch.AllowedMethods, DefaultAllowedMethods)
		}
		if ch.Response.StatusCode != DefaultResponseStatusCode {
			t.Errorf("Response.StatusCode = %d, want %d", ch.Response.StatusCode, DefaultResponseStatusCode)
		}
		if ch.Response.Headers["Content-Type"] != "application/json" {
			t.Errorf("Response.Headers = %v, want default Content-Type", ch.Response.Headers)
		}
		if ch.Limits.MaxBodySize != DefaultMaxBodySizeBytes {
			t.Errorf("Limits.MaxBodySize = %s, want %s", ch.Limits.MaxBodySize, types.ByteSize(DefaultMaxBodySizeBytes))
		}
		if ch.Limits.ReadTimeout != DefaultReadTimeout {
			t.Errorf("Limits.ReadTimeout = %s, want %s", ch.Limits.ReadTimeout, DefaultReadTimeout)
		}
		if !slices.Equal(ch.Capture.Headers, DefaultCaptureHeaders) {
			t.Errorf("Capture.Headers = %v, want %v", ch.Capture.Headers, DefaultCaptureHeaders)
		}
		if !slices.Equal(ch.Capture.Redact, DefaultRedactHeaders) {
			t.Errorf("Capture.Redact = %v, want %v", ch.Capture.Redact, DefaultRedactHeaders)
		}
		if ch.Capture.QueryParams == nil || *ch.Capture.QueryParams != DefaultQueryParams {
			t.Errorf("Capture.QueryParams = %v, want %t", ch.Capture.QueryParams, DefaultQueryParams)
		}
	})

	t.Run("defaults cap safely when global ceiling is smaller than package default", func(t *testing.T) {
		ch := &ChannelConfig{Name: "tight"}
		if err := ch.Validate(512*types.KB, 2*time.Second); err != nil {
			t.Fatalf("Validate() failed when ceiling is below default: %v", err)
		}
		if ch.Limits.MaxBodySize != 512*types.KB {
			t.Errorf("MaxBodySize = %s, want 512KB", ch.Limits.MaxBodySize)
		}
		if ch.Limits.ReadTimeout != 2*time.Second {
			t.Errorf("ReadTimeout = %s, want 2s", ch.Limits.ReadTimeout)
		}
	})
}

func TestChannelConfig_Validate_NameRules(t *testing.T) {
	var nilCh *ChannelConfig
	if err := nilCh.Validate(0, 0); err == nil {
		t.Fatal("nil ChannelConfig.Validate() should fail")
	}

	invalidNames := []struct {
		name  string
		value string
	}{
		{name: "empty", value: ""},
		{name: "whitespace only", value: "   "},
		{name: "path traversal", value: "../admin"},
		{name: "slash breaks HTTP path segment", value: "team/stripe"},
		{name: "spaces", value: "my channel"},
		{name: "dots disallowed", value: "stripe.v1"},
		{name: "exceeds MaxChannelNameLen", value: strings.Repeat("a", MaxChannelNameLen+1)},
	}

	for _, tc := range invalidNames {
		t.Run(tc.name, func(t *testing.T) {
			ch := &ChannelConfig{Name: tc.value}
			if err := ch.Validate(0, 0); err == nil {
				t.Fatalf("Validate() accepted invalid name %q", tc.value)
			}
		})
	}

	valid := &ChannelConfig{Name: "Stripe_Prod-01"}
	if err := valid.Validate(0, 0); err != nil {
		t.Fatalf("Validate() rejected valid slug %q: %v", valid.Name, err)
	}
}

func TestChannelConfig_Validate_AllowedMethods(t *testing.T) {
	t.Run("normalizes case and surrounding whitespace", func(t *testing.T) {
		ch := &ChannelConfig{
			Name:           "orders",
			AllowedMethods: []string{" post ", "put"},
		}
		if err := ch.Validate(0, 0); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		want := []string{http.MethodPost, http.MethodPut}
		if !slices.Equal(ch.AllowedMethods, want) {
			t.Fatalf("AllowedMethods = %v, want %v", ch.AllowedMethods, want)
		}
	})

	t.Run("rejects explicit empty slice, unsupported methods, and duplicates", func(t *testing.T) {
		cases := []struct {
			name    string
			methods []string
		}{
			{name: "explicit empty slice", methods: []string{}},
			{name: "unsupported method", methods: []string{"TRACE"}},
			{name: "exact duplicate", methods: []string{"POST", "POST"}},
			{name: "case-insensitive duplicate", methods: []string{"post", "POST"}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ch := &ChannelConfig{Name: "orders", AllowedMethods: tc.methods}
				if err := ch.Validate(0, 0); err == nil {
					t.Fatalf("Validate() accepted invalid AllowedMethods %v", tc.methods)
				}
			})
		}
	})
}

func TestResponseCh_Validate_HTTPComplianceAndSecurity(t *testing.T) {
	t.Run("204 No Content forbids body and does not inject default Content-Type", func(t *testing.T) {
		withBody := &ResponseCh{StatusCode: http.StatusNoContent, Body: "not allowed"}
		if err := withBody.Validate(); err == nil {
			t.Fatal("Validate() accepted 204 No Content with non-empty body")
		}

		clean := &ResponseCh{StatusCode: http.StatusNoContent}
		if err := clean.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error for clean 204: %v", err)
		}
		if len(clean.Headers) != 0 {
			t.Fatalf("204 No Content should not receive default Content-Type header, got %v", clean.Headers)
		}
	})

	t.Run("explicit empty headers map is respected on 200", func(t *testing.T) {
		resp := &ResponseCh{StatusCode: http.StatusOK, Headers: map[string]string{}}
		if err := resp.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		if len(resp.Headers) != 0 {
			t.Fatalf("explicit empty Headers was overwritten with %v", resp.Headers)
		}
	})

	t.Run("canonicalizes valid headers and rejects duplicates, CRLF injection, and forbidden headers", func(t *testing.T) {
		okResp := &ResponseCh{
			StatusCode: http.StatusOK,
			Headers:    map[string]string{"x-custom-id": "abc-123"},
		}
		if err := okResp.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		if okResp.Headers["X-Custom-Id"] != "abc-123" {
			t.Fatalf("header was not canonicalized: %v", okResp.Headers)
		}

		invalidCases := []struct {
			name string
			resp ResponseCh
		}{
			{
				name: "unsupported status code",
				resp: ResponseCh{StatusCode: http.StatusInternalServerError},
			},
			{
				name: "CRLF injection in header value",
				resp: ResponseCh{StatusCode: http.StatusOK, Headers: map[string]string{"X-Test": "ok\r\nX-Injected: evil"}},
			},
			{
				name: "LF injection in header value",
				resp: ResponseCh{StatusCode: http.StatusOK, Headers: map[string]string{"X-Test": "ok\nevil"}},
			},
			{
				name: "invalid characters in header name",
				resp: ResponseCh{StatusCode: http.StatusOK, Headers: map[string]string{"Bad Header": "value"}},
			},
			{
				name: "empty header value",
				resp: ResponseCh{StatusCode: http.StatusOK, Headers: map[string]string{"X-Test": "   "}},
			},
			{
				name: "case-insensitive duplicate header",
				resp: ResponseCh{StatusCode: http.StatusOK, Headers: map[string]string{"Content-Type": "application/json", "content-type": "text/plain"}},
			},
			{
				name: "forbidden Content-Length header",
				resp: ResponseCh{StatusCode: http.StatusOK, Headers: map[string]string{"content-length": "42"}},
			},
			{
				name: "forbidden Transfer-Encoding header",
				resp: ResponseCh{StatusCode: http.StatusOK, Headers: map[string]string{"Transfer-Encoding": "chunked"}},
			},
			{
				name: "forbidden TE header",
				resp: ResponseCh{StatusCode: http.StatusOK, Headers: map[string]string{"TE": "trailers"}},
			},
		}

		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				r := tc.resp
				if err := r.Validate(); err == nil {
					t.Fatalf("Validate() accepted invalid ResponseCh: %+v", r)
				}
			})
		}
	})
}

func TestLimitsCh_Validate_RespectsCeilings(t *testing.T) {
	t.Run("allows higher values when global ceiling allows them", func(t *testing.T) {
		l := &LimitsCh{MaxBodySize: 50 * types.MB, ReadTimeout: 2 * time.Minute}
		if err := l.Validate(100*types.MB, 3*time.Minute); err != nil {
			t.Fatalf("Validate() rejected values within custom ceiling: %v", err)
		}
	})

	t.Run("rejects values exceeding ceiling or negative", func(t *testing.T) {
		cases := []struct {
			name       string
			limits     LimitsCh
			maxBody    types.ByteSize
			maxTimeout time.Duration
		}{
			{
				name:       "body above default ceiling",
				limits:     LimitsCh{MaxBodySize: 26 * types.MB},
				maxBody:    MaxReadBodySizeBytes,
				maxTimeout: MaxReadTimeout,
			},
			{
				name:       "body above custom ceiling",
				limits:     LimitsCh{MaxBodySize: 2 * types.MB},
				maxBody:    1 * types.MB,
				maxTimeout: MaxReadTimeout,
			},
			{
				name:       "negative body size",
				limits:     LimitsCh{MaxBodySize: -1},
				maxBody:    MaxReadBodySizeBytes,
				maxTimeout: MaxReadTimeout,
			},
			{
				name:       "timeout above ceiling",
				limits:     LimitsCh{ReadTimeout: 61 * time.Second},
				maxBody:    MaxReadBodySizeBytes,
				maxTimeout: MaxReadTimeout,
			},
			{
				name:       "negative timeout",
				limits:     LimitsCh{ReadTimeout: -time.Second},
				maxBody:    MaxReadBodySizeBytes,
				maxTimeout: MaxReadTimeout,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				l := tc.limits
				if err := l.Validate(tc.maxBody, tc.maxTimeout); err == nil {
					t.Fatalf("Validate() accepted invalid limits %+v", l)
				}
			})
		}
	})
}

func TestCaptureCh_Validate_SecurityAndExplicitEmpty(t *testing.T) {
	t.Run("explicit empty headers stays empty while explicit empty redact enforces security defaults", func(t *testing.T) {
		c := &CaptureCh{
			Headers: []string{},
			Redact:  []string{},
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		if len(c.Headers) != 0 {
			t.Fatalf("explicit empty Capture.Headers was overwritten with %v", c.Headers)
		}
		if !slices.Equal(c.Redact, DefaultRedactHeaders) {
			t.Fatalf("empty Capture.Redact must fall back to DefaultRedactHeaders; got %v", c.Redact)
		}
	})

	t.Run("rejects unsafe wildcard combinations, invalid header names, and duplicates", func(t *testing.T) {
		cases := []struct {
			name    string
			capture CaptureCh
		}{
			{
				name:    "wildcard combined with explicit header in capture.headers",
				capture: CaptureCh{Headers: []string{"*", "X-Request-Id"}},
			},
			{
				name:    "empty entry in capture.headers",
				capture: CaptureCh{Headers: []string{"  "}},
			},
			{
				name:    "prefix glob disallowed in capture.headers",
				capture: CaptureCh{Headers: []string{"X-Custom-*"}},
			},
			{
				name:    "case-insensitive duplicate in capture.headers",
				capture: CaptureCh{Headers: []string{"X-Trace-Id", "x-trace-id"}},
			},
			{
				name:    "wildcard disallowed in capture.redact",
				capture: CaptureCh{Redact: []string{"*"}},
			},
			{
				name:    "prefix glob disallowed in capture.redact",
				capture: CaptureCh{Redact: []string{"X-Secret-*"}},
			},
			{
				name:    "case-insensitive duplicate in capture.redact",
				capture: CaptureCh{Redact: []string{"Authorization", "authorization"}},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := tc.capture
				if err := c.Validate(); err == nil {
					t.Fatalf("Validate() accepted invalid CaptureCh: %+v", c)
				}
			})
		}
	})
}

func TestLoadChannels(t *testing.T) {
	t.Run("fails fast when channels directory does not exist", func(t *testing.T) {
		missingDir := filepath.Join(t.TempDir(), "does-not-exist")
		cfg := &Config{ChannelsDir: missingDir, channels: make(map[string]*ChannelConfig)}

		if err := LoadChannels(cfg); err == nil {
			t.Fatal("LoadChannels() succeeded for nonexistent directory, expected fail-fast error")
		}
		if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
			t.Fatal("LoadChannels() must not create missing channels directory")
		}
	})

	t.Run("loads valid YAML files and ignores non-YAML, hidden files, and subdirectories", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "stripe.yml"), "name: stripe\nenabled: true\nlimits:\n  max_body_size: 2MB\n")
		writeFile(t, filepath.Join(dir, ".hidden.yml"), "name: hidden\n")
		writeFile(t, filepath.Join(dir, "notes.txt"), "not yaml")
		if err := os.Mkdir(filepath.Join(dir, "nested"), 0o755); err != nil {
			t.Fatal(err)
		}

		cfg := &Config{
			ChannelsDir:    dir,
			MaxBodyCeiling: 5 * types.MB,
			MaxReadTimeout: 30 * time.Second,
			channels:       make(map[string]*ChannelConfig),
		}
		if err := LoadChannels(cfg); err != nil {
			t.Fatalf("LoadChannels() unexpected error: %v", err)
		}

		ch, ok := cfg.Get("stripe")
		if !ok {
			t.Fatal("expected channel \"stripe\" to be loaded")
		}
		if ch.fileName != "stripe.yml" || ch.Limits.MaxBodySize != 2*types.MB {
			t.Fatalf("unexpected channel state: fileName=%q MaxBodySize=%s", ch.fileName, ch.Limits.MaxBodySize)
		}
		if _, hiddenLoaded := cfg.Get("hidden"); hiddenLoaded {
			t.Fatal("hidden file .hidden.yml must be ignored")
		}
	})

	t.Run("rejects unknown YAML fields, oversized files, empty files, and duplicate names atomically", func(t *testing.T) {
		cases := []struct {
			name  string
			files map[string]string
		}{
			{
				name: "unknown YAML field (typo)",
				files: map[string]string{
					"valid.yml": "name: valid\n",
					"typo.yml":  "name: broken\nenabld: true\n",
				},
			},
			{
				name: "empty YAML file",
				files: map[string]string{
					"valid.yml": "name: valid\n",
					"empty.yml": "",
				},
			},
			{
				name: "comments-only YAML file",
				files: map[string]string{
					"valid.yml":    "name: valid\n",
					"comments.yml": "# only a comment\n",
				},
			},
			{
				name: "oversized YAML file exceeding MaxChannelFileSize",
				files: map[string]string{
					"valid.yml": "name: valid\n",
					"huge.yml":  "name: huge\nresponse:\n  body: \"" + strings.Repeat("a", MaxChannelFileSize+10) + "\"\n",
				},
			},
			{
				name: "duplicate channel name across files",
				files: map[string]string{
					"a.yml": "name: dup\n",
					"b.yml": "name: dup\n",
				},
			},
			{
				name: "channel exceeds global MaxBodyCeiling",
				files: map[string]string{
					"valid.yml": "name: valid\n",
					"big.yml":   "name: big\nlimits:\n  max_body_size: 10MB\n",
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				for name, content := range tc.files {
					writeFile(t, filepath.Join(dir, name), content)
				}

				cfg := &Config{
					ChannelsDir:    dir,
					MaxBodyCeiling: 5 * types.MB,
					MaxReadTimeout: 30 * time.Second,
					channels:       make(map[string]*ChannelConfig),
				}
				if err := LoadChannels(cfg); err == nil {
					t.Fatal("LoadChannels() succeeded, expected error")
				}

				// Atomicity invariant: if any file fails, cfg must not be partially populated.
				if _, ok := cfg.Get("valid"); ok {
					t.Fatal("LoadChannels() partially populated cfg despite returning an error")
				}
			})
		}
	})
}

func TestSyncChannels_FailFastValidation(t *testing.T) {
	t.Run("fails fast if channels directory does not exist", func(t *testing.T) {
		missingDir := filepath.Join(t.TempDir(), "missing")
		cfg := &Config{ChannelsDir: missingDir}

		if err := SyncChannels(context.Background(), cfg); err == nil {
			t.Fatal("SyncChannels() succeeded for missing directory, expected fail-fast error")
		}
		if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
			t.Fatal("SyncChannels() must not create missing channels directory")
		}
	})

	t.Run("fails fast if channels path is a regular file instead of directory", func(t *testing.T) {
		filePath := filepath.Join(t.TempDir(), "not-a-dir")
		writeFile(t, filePath, "content")

		cfg := &Config{ChannelsDir: filePath}
		if err := SyncChannels(context.Background(), cfg); err == nil {
			t.Fatal("SyncChannels() succeeded when ChannelsDir is a file, expected error")
		}
	})
}

func TestSyncChannels_HotReloadLifecycle(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		ChannelsDir:    dir,
		MaxBodyCeiling: MaxReadBodySizeBytes,
		MaxReadTimeout: MaxReadTimeout,
		channels:       make(map[string]*ChannelConfig),
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- SyncChannels(ctx, cfg)
	}()

	// Give fsnotify a moment to attach the watch before creating files.
	time.Sleep(50 * time.Millisecond)

	// 1. Create a valid channel file -> must appear after debounce.
	alphaFile := filepath.Join(dir, "alpha.yml")
	writeFile(t, alphaFile, "name: alpha\nenabled: true\nresponse:\n  status_code: 200\n")
	waitUntil(t, 2*time.Second, func() bool {
		ch, ok := cfg.Get("alpha")
		return ok && ch.Enabled && ch.Response.StatusCode == http.StatusOK
	}, "channel alpha to be synced on create")

	// 2. Save broken YAML -> previous valid version must remain intact.
	writeFile(t, alphaFile, "name: alpha\nunknown_field: boom\n")
	time.Sleep(ChannelSyncDebounce + 150*time.Millisecond)
	if ch, ok := cfg.Get("alpha"); !ok || !ch.Enabled {
		t.Fatalf("broken YAML overwrote or deleted previous valid channel: ch=%v ok=%v", ch, ok)
	}

	// 3. Edit same file changing `name:` from alpha -> beta -> beta must appear and alpha must be removed.
	writeFile(t, alphaFile, "name: beta\nenabled: false\nresponse:\n  status_code: 202\n")
	waitUntil(t, 2*time.Second, func() bool {
		ch, ok := cfg.Get("beta")
		_, oldExists := cfg.Get("alpha")
		return ok && !ch.Enabled && !oldExists
	}, "channel rename alpha -> beta without leaving orphan")

	// 4. Another file trying to hijack `name: beta` must be rejected while keeping original beta.
	conflictFile := filepath.Join(dir, "conflict.yml")
	writeFile(t, conflictFile, "name: beta\nenabled: true\n")
	time.Sleep(ChannelSyncDebounce + 150*time.Millisecond)
	if ch, ok := cfg.Get("beta"); !ok || ch.fileName != "alpha.yml" || ch.Enabled {
		t.Fatalf("conflicting file hijacked channel beta: ch=%+v ok=%v", ch, ok)
	}

	// 5. Removing alpha.yml must remove beta from cfg.
	if err := os.Remove(alphaFile); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 2*time.Second, func() bool {
		_, ok := cfg.Get("beta")
		return !ok
	}, "channel beta to be removed when alpha.yml is deleted")

	// 6. Canceling context must stop SyncChannels cleanly with nil error.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SyncChannels() returned error on graceful cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SyncChannels() did not stop after context cancellation")
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
