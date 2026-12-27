package types_test

import (
	"testing"

	"ackbird/internal/types"

	"go.yaml.in/yaml/v4"
)

func TestParseByteSize_ValidInputs(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  types.ByteSize
	}{
		{
			name:  "empty string signals caller to apply default",
			input: "",
			want:  0,
		},
		{
			name:  "whitespace only signals caller to apply default",
			input: "   \t  ",
			want:  0,
		},
		{
			name:  "bare integer defaults to bytes",
			input: "1048576",
			want:  1 * types.MB,
		},
		{
			name:  "explicit bytes unit",
			input: "512B",
			want:  512,
		},
		{
			name:  "kilobytes unit uses binary 1024 base",
			input: "10KB",
			want:  10 * types.KB,
		},
		{
			name:  "megabytes unit uses binary 1024x1024 base",
			input: "25MB",
			want:  25 * types.MB,
		},
		{
			name:  "case insensitive with inner and outer whitespace",
			input: "  10 kb  ",
			want:  10 * types.KB,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := types.ParseByteSize(tc.input)
			if err != nil {
				t.Fatalf("ParseByteSize(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ParseByteSize(%q) = %d, want %d", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseByteSize_RejectsInvalidAndUnsafeValues(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "explicit zero bytes must not silently fall back to default", input: "0"},
		{name: "explicit zero B", input: "0B"},
		{name: "explicit zero KB", input: "0KB"},
		{name: "explicit zero MB", input: "0MB"},
		{name: "negative value", input: "-10KB"},
		{name: "unsupported GB unit", input: "1GB"},
		{name: "fractional decimal value", input: "1.5MB"},
		{name: "non-numeric text", input: "abc"},
		{name: "unit without number", input: "MB"},
		{name: "int64 multiplication overflow in MB", input: "999999999999999MB"},
		{name: "int64 parse overflow", input: "9223372036854775808"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := types.ParseByteSize(tc.input)
			if err == nil {
				t.Fatalf("ParseByteSize(%q) succeeded with %d, expected error", tc.input, got)
			}
		})
	}
}

func TestByteSize_UnmarshalYAML(t *testing.T) {
	type doc struct {
		MaxBodySize types.ByteSize `yaml:"max_body_size"`
	}

	t.Run("decodes valid YAML representations", func(t *testing.T) {
		tests := []struct {
			name string
			raw  string
			want types.ByteSize
		}{
			{name: "human readable MB string", raw: "max_body_size: 25MB\n", want: 25 * types.MB},
			{name: "quoted KB string", raw: "max_body_size: \"10KB\"\n", want: 10 * types.KB},
			{name: "raw YAML integer in bytes", raw: "max_body_size: 2048\n", want: 2048},
			{name: "null yields zero so Validate applies default", raw: "max_body_size: null\n", want: 0},
			{name: "empty value yields zero so Validate applies default", raw: "max_body_size:\n", want: 0},
			{name: "omitted key leaves zero", raw: "{}\n", want: 0},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				var d doc
				if err := yaml.Unmarshal([]byte(tc.raw), &d); err != nil {
					t.Fatalf("yaml.Unmarshal(%q) unexpected error: %v", tc.raw, err)
				}
				if d.MaxBodySize != tc.want {
					t.Fatalf("got %d, want %d", d.MaxBodySize, tc.want)
				}
			})
		}
	})

	t.Run("rejects invalid YAML types and explicit zero", func(t *testing.T) {
		invalid := []struct {
			name string
			raw  string
		}{
			{name: "explicit zero integer", raw: "max_body_size: 0\n"},
			{name: "explicit zero string", raw: "max_body_size: \"0MB\"\n"},
			{name: "boolean scalar", raw: "max_body_size: true\n"},
			{name: "float scalar", raw: "max_body_size: 1.5\n"},
			{name: "sequence node", raw: "max_body_size: [1MB]\n"},
			{name: "mapping node", raw: "max_body_size: {size: 1MB}\n"},
		}

		for _, tc := range invalid {
			t.Run(tc.name, func(t *testing.T) {
				var d doc
				if err := yaml.Unmarshal([]byte(tc.raw), &d); err == nil {
					t.Fatalf("yaml.Unmarshal(%q) succeeded with %d, expected error", tc.raw, d.MaxBodySize)
				}
			})
		}
	})
}

func TestByteSize_String(t *testing.T) {
	tests := []struct {
		size types.ByteSize
		want string
	}{
		{size: 1 * types.MB, want: "1MB"},
		{size: 25 * types.MB, want: "25MB"},
		{size: 10 * types.KB, want: "10KB"},
		{size: 1500, want: "1500B"},
		{size: 1536, want: "1536B"},
		{size: 0, want: "0B"},
	}

	for _, tc := range tests {
		if got := tc.size.String(); got != tc.want {
			t.Errorf("ByteSize(%d).String() = %q, want %q", tc.size, got, tc.want)
		}
	}
}
