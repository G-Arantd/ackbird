package config

import (
	"ackbird/internal/types"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testValidSecretKey = "super-secret-key-for-testing-ackbird-32bytes"

func clearConfigEnv(t *testing.T) {
	t.Helper()
	keys := []string{
		"ACKBIRD_ADDR",
		"ACKBIRD_PORT",
		"ACKBIRD_CHANNELS_DIR",
		"ACKBIRD_DATABASE_PATH",
		"ACKBIRD_SECRET_KEY",
		"ACKBIRD_SECRET_KEY_FILE",
		"ACKBIRD_MAX_BODY_CEILING",
		"ACKBIRD_MAX_READ_TIMEOUT",
	}
	for _, k := range keys {
		t.Setenv(k, "")
	}
}

func TestLoadConfig_ListenAddrPrecedence(t *testing.T) {
	tests := []struct {
		name     string
		addrEnv  string
		portEnv  string
		wantAddr string
		wantPort int
	}{
		{
			name:     "defaults when neither ACKBIRD_ADDR nor ACKBIRD_PORT is set",
			wantAddr: DefaultAddr,
			wantPort: DefaultPort,
		},
		{
			name:     "ACKBIRD_PORT without colon builds :port listen address",
			portEnv:  "8080",
			wantAddr: ":8080",
			wantPort: 8080,
		},
		{
			name:     "ACKBIRD_PORT with leading colon is accepted",
			portEnv:  ":9090",
			wantAddr: ":9090",
			wantPort: 9090,
		},
		{
			name:     "ACKBIRD_ADDR takes precedence over ACKBIRD_PORT",
			addrEnv:  "127.0.0.1:7000",
			portEnv:  "8080",
			wantAddr: "127.0.0.1:7000",
			wantPort: 7000,
		},
		{
			name:     "IPv6 bracketed ACKBIRD_ADDR is parsed correctly",
			addrEnv:  "[::1]:5107",
			wantAddr: "[::1]:5107",
			wantPort: 5107,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearConfigEnv(t)
			t.Setenv("ACKBIRD_SECRET_KEY", testValidSecretKey)
			t.Setenv("ACKBIRD_ADDR", tc.addrEnv)
			t.Setenv("ACKBIRD_PORT", tc.portEnv)

			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig() unexpected error: %v", err)
			}
			if cfg.Addr != tc.wantAddr || cfg.Port != tc.wantPort {
				t.Fatalf("got Addr=%q Port=%d, want Addr=%q Port=%d", cfg.Addr, cfg.Port, tc.wantAddr, tc.wantPort)
			}
		})
	}
}

func TestLoadConfig_RejectsInvalidListenAddrAndPort(t *testing.T) {
	tests := []struct {
		name    string
		addrEnv string
		portEnv string
	}{
		{name: "ACKBIRD_ADDR missing port", addrEnv: "127.0.0.1"},
		{name: "ACKBIRD_ADDR non-numeric port", addrEnv: "127.0.0.1:abc"},
		{name: "ACKBIRD_ADDR port zero", addrEnv: "127.0.0.1:0"},
		{name: "ACKBIRD_ADDR port above 65535", addrEnv: "127.0.0.1:65536"},
		{name: "ACKBIRD_PORT non-numeric", portEnv: "abc"},
		{name: "ACKBIRD_PORT zero", portEnv: "0"},
		{name: "ACKBIRD_PORT negative", portEnv: "-1"},
		{name: "ACKBIRD_PORT above 65535", portEnv: "70000"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearConfigEnv(t)
			t.Setenv("ACKBIRD_SECRET_KEY", testValidSecretKey)
			t.Setenv("ACKBIRD_ADDR", tc.addrEnv)
			t.Setenv("ACKBIRD_PORT", tc.portEnv)

			if _, err := LoadConfig(); err == nil {
				t.Fatalf("LoadConfig() succeeded for addr=%q port=%q, expected error", tc.addrEnv, tc.portEnv)
			}
		})
	}
}

func TestLoadConfig_SecretKeySecurity(t *testing.T) {
	t.Run("requires either ACKBIRD_SECRET_KEY or ACKBIRD_SECRET_KEY_FILE", func(t *testing.T) {
		clearConfigEnv(t)
		if _, err := LoadConfig(); err == nil {
			t.Fatal("LoadConfig() succeeded without secret key, expected error")
		}
	})

	t.Run("rejects setting both ACKBIRD_SECRET_KEY and ACKBIRD_SECRET_KEY_FILE", func(t *testing.T) {
		clearConfigEnv(t)
		secretFile := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(secretFile, []byte(testValidSecretKey), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ACKBIRD_SECRET_KEY", testValidSecretKey)
		t.Setenv("ACKBIRD_SECRET_KEY_FILE", secretFile)

		if _, err := LoadConfig(); err == nil {
			t.Fatal("LoadConfig() succeeded with both secret env and file set, expected error")
		}
	})

	t.Run("rejects weak secret key without leaking its value in the error", func(t *testing.T) {
		clearConfigEnv(t)
		weakSecret := "too-short-secret-123"
		t.Setenv("ACKBIRD_SECRET_KEY", weakSecret)

		_, err := LoadConfig()
		if err == nil {
			t.Fatal("LoadConfig() accepted weak secret key, expected error")
		}
		if strings.Contains(err.Error(), weakSecret) {
			t.Fatalf("error message leaked secret value: %v", err)
		}
	})

	t.Run("loads and trims secret from ACKBIRD_SECRET_KEY_FILE", func(t *testing.T) {
		clearConfigEnv(t)
		secretFile := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(secretFile, []byte("  "+testValidSecretKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ACKBIRD_SECRET_KEY_FILE", secretFile)

		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}
		if cfg.SecretKey != testValidSecretKey {
			t.Fatalf("SecretKey mismatch: got %q, want %q", cfg.SecretKey, testValidSecretKey)
		}
	})

	t.Run("rejects empty, missing, or oversized secret key file", func(t *testing.T) {
		dir := t.TempDir()

		emptyFile := filepath.Join(dir, "empty")
		if err := os.WriteFile(emptyFile, []byte("   \n"), 0o600); err != nil {
			t.Fatal(err)
		}

		oversizedFile := filepath.Join(dir, "oversized")
		if err := os.WriteFile(oversizedFile, []byte(strings.Repeat("a", MaxSecretKeyFileSize+1)), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, path := range []string{filepath.Join(dir, "missing"), emptyFile, oversizedFile} {
			clearConfigEnv(t)
			t.Setenv("ACKBIRD_SECRET_KEY_FILE", path)
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("LoadConfig() accepted invalid secret file %q, expected error", path)
			}
		}
	})

	t.Run("SecretKey is excluded from JSON serialization", func(t *testing.T) {
		clearConfigEnv(t)
		t.Setenv("ACKBIRD_SECRET_KEY", testValidSecretKey)

		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}

		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("json.Marshal(cfg) unexpected error: %v", err)
		}
		if strings.Contains(string(data), testValidSecretKey) {
			t.Fatalf("JSON output leaked SecretKey: %s", data)
		}
	})
}

func TestLoadConfig_HardCeilingsAndErrorAggregation(t *testing.T) {
	t.Run("rejects ceilings above hard safety limits", func(t *testing.T) {
		clearConfigEnv(t)
		t.Setenv("ACKBIRD_SECRET_KEY", testValidSecretKey)
		t.Setenv("ACKBIRD_MAX_BODY_CEILING", "501MB")
		t.Setenv("ACKBIRD_MAX_READ_TIMEOUT", "6m")

		_, err := LoadConfig()
		if err == nil {
			t.Fatal("LoadConfig() accepted values above hard ceiling, expected error")
		}
		if !strings.Contains(err.Error(), "ACKBIRD_MAX_BODY_CEILING") || !strings.Contains(err.Error(), "ACKBIRD_MAX_READ_TIMEOUT") {
			t.Fatalf("expected aggregated error mentioning both ceilings, got: %v", err)
		}
	})

	t.Run("rejects non-positive duration cleanly without formatting nil error", func(t *testing.T) {
		for _, raw := range []string{"0s", "-5s"} {
			clearConfigEnv(t)
			t.Setenv("ACKBIRD_SECRET_KEY", testValidSecretKey)
			t.Setenv("ACKBIRD_MAX_READ_TIMEOUT", raw)

			_, err := LoadConfig()
			if err == nil {
				t.Fatalf("LoadConfig() accepted ACKBIRD_MAX_READ_TIMEOUT=%q, expected error", raw)
			}
			if strings.Contains(err.Error(), "<nil>") {
				t.Fatalf("error message contains malformed <nil>: %v", err)
			}
		}
	})

	t.Run("reports all configuration errors at once via errors.Join", func(t *testing.T) {
		clearConfigEnv(t)
		t.Setenv("ACKBIRD_PORT", "invalid")
		t.Setenv("ACKBIRD_MAX_BODY_CEILING", "0MB")
		t.Setenv("ACKBIRD_MAX_READ_TIMEOUT", "not-a-duration")
		// ACKBIRD_SECRET_KEY intentionally omitted

		_, err := LoadConfig()
		if err == nil {
			t.Fatal("LoadConfig() succeeded with multiple invalid env vars, expected error")
		}
		msg := err.Error()
		for _, expected := range []string{
			"ACKBIRD_PORT",
			"ACKBIRD_MAX_BODY_CEILING",
			"ACKBIRD_MAX_READ_TIMEOUT",
			"ACKBIRD_SECRET_KEY",
		} {
			if !strings.Contains(msg, expected) {
				t.Errorf("aggregated error missing %q; full error:\n%s", expected, msg)
			}
		}
	})

	t.Run("accepts valid custom global settings within hard limits", func(t *testing.T) {
		clearConfigEnv(t)
		t.Setenv("ACKBIRD_SECRET_KEY", testValidSecretKey)
		t.Setenv("ACKBIRD_CHANNELS_DIR", "/tmp/custom-channels")
		t.Setenv("ACKBIRD_DATABASE_PATH", "/tmp/custom.db")
		t.Setenv("ACKBIRD_MAX_BODY_CEILING", "100MB")
		t.Setenv("ACKBIRD_MAX_READ_TIMEOUT", "2m")

		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}
		if cfg.ChannelsDir != "/tmp/custom-channels" ||
			cfg.DatabaseDir != "/tmp/custom.db" ||
			cfg.MaxBodyCeiling != 100*types.MB ||
			cfg.MaxReadTimeout != 2*time.Minute {
			t.Fatalf("unexpected loaded config: %+v", cfg)
		}
	})
}

func TestConfig_SetNilMapSafety(t *testing.T) {
	var cfg Config // zero value with nil channels map
	ch := &ChannelConfig{Name: "stripe", fileName: "stripe.yml"}

	cfg.Set(ch.Name, ch)

	got, ok := cfg.Get("stripe")
	if !ok || got != ch {
		t.Fatalf("Get(\"stripe\") = (%v, %v), want (%v, true)", got, ok, ch)
	}
}

func TestConfig_UpsertByFileAndDeleteByFile(t *testing.T) {
	var cfg Config

	initial := &ChannelConfig{Name: "default", fileName: "default.yml", Enabled: true}
	if err := cfg.UpsertByFile(initial); err != nil {
		t.Fatalf("UpsertByFile(initial) unexpected error: %v", err)
	}

	// Another file must NOT be allowed to hijack an existing channel name.
	hijack := &ChannelConfig{Name: "default", fileName: "other.yml", Enabled: false}
	if err := cfg.UpsertByFile(hijack); err == nil {
		t.Fatal("UpsertByFile allowed a different file to overwrite an existing channel name")
	}
	if got, ok := cfg.Get("default"); !ok || got.fileName != "default.yml" {
		t.Fatalf("original channel was corrupted after hijack attempt: got=%v ok=%v", got, ok)
	}

	// Renaming `name:` inside the same file must clean up the old key (no orphan route).
	renamed := &ChannelConfig{Name: "stripe", fileName: "default.yml", Enabled: true}
	if err := cfg.UpsertByFile(renamed); err != nil {
		t.Fatalf("UpsertByFile(renamed) unexpected error: %v", err)
	}
	if _, exists := cfg.Get("default"); exists {
		t.Fatal("old channel name \"default\" remained orphaned after same-file rename")
	}
	if got, ok := cfg.Get("stripe"); !ok || got.fileName != "default.yml" {
		t.Fatalf("renamed channel \"stripe\" not found: got=%v ok=%v", got, ok)
	}

	// DeleteByFile must locate and remove the channel using only the YAML filename.
	removedName, removed := cfg.DeleteByFile("default.yml")
	if !removed || removedName != "stripe" {
		t.Fatalf("DeleteByFile(\"default.yml\") = (%q, %v), want (\"stripe\", true)", removedName, removed)
	}
	if _, exists := cfg.Get("stripe"); exists {
		t.Fatal("channel \"stripe\" still exists after DeleteByFile")
	}

	if name, ok := cfg.DeleteByFile("nonexistent.yml"); ok || name != "" {
		t.Fatalf("DeleteByFile(\"nonexistent.yml\") = (%q, %v), want (\"\", false)", name, ok)
	}
}

func TestConfig_ConcurrentAccess(t *testing.T) {
	cfg := &Config{channels: make(map[string]*ChannelConfig)}
	var wg sync.WaitGroup

	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			name := "ch_" + string(rune('a'+id))
			file := name + ".yml"
			for range 100 {
				_ = cfg.UpsertByFile(&ChannelConfig{Name: name, fileName: file, Enabled: true})
				cfg.Get(name)
				cfg.DeleteByFile(file)
			}
		}(i)
	}

	wg.Wait()
}
