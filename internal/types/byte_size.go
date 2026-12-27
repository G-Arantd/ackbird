package types

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

const (
	KB = 1 << 10
	MB = 1 << 20
)

var (
	ByteSizeRegex = regexp.MustCompile(`^(\d+)\s*(B|KB|MB)?$`)
)

// --- ByteSize ---

type ByteSize int64

func (b ByteSize) String() string {
	switch {
	case b >= MB && b%MB == 0:
		return fmt.Sprintf("%dMB", b/MB)
	case b >= KB && b%KB == 0:
		return fmt.Sprintf("%dKB", b/KB)
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func (b *ByteSize) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return errors.New(`max_body_size must be a scalar value like "25MB" or "10KB"`)
	}

	switch node.ShortTag() {
	case "!!null":
		*b = 0
		return nil
	case "!!str", "!!int":
		parsed, err := ParseByteSize(node.Value)
		if err != nil {
			return err
		}
		*b = parsed
		return nil
	default:
		return fmt.Errorf(`invalid max_body_size value %q (expected string like "25MB" or integer bytes)`, node.Value)
	}
}

func ParseByteSize(sizeStr string) (ByteSize, error) {
	str := strings.TrimSpace(strings.ToUpper(sizeStr))
	if str == "" {
		return 0, nil
	}

	matches := ByteSizeRegex.FindStringSubmatch(str)
	if len(matches) < 2 {
		return 0, fmt.Errorf("invalid body size format %q (expected B, KB, or MB)", sizeStr)
	}

	val, err := strconv.ParseInt(matches[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid body size number %q: %w", sizeStr, err)
	}
	if val == 0 {
		return 0, errors.New("body size must be greater than zero")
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
		multiplier = KB
	case "MB":
		multiplier = MB
	default:
		return 0, fmt.Errorf("unsupported body size unit %q (allowed: B, KB, MB)", unit)
	}

	if val > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("body size %q overflows int64", sizeStr)
	}

	return ByteSize(val * multiplier), nil
}
