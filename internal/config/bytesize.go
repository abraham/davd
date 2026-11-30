package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

var byteSizeUnits = map[string]int64{
	"":    1,
	"B":   1,
	"KB":  1_000,
	"MB":  1_000_000,
	"GB":  1_000_000_000,
	"TB":  1_000_000_000_000,
	"PB":  1_000_000_000_000_000,
	"KiB": 1 << 10,
	"MiB": 1 << 20,
	"GiB": 1 << 30,
	"TiB": 1 << 40,
	"PiB": 1 << 50,
}

// ParseByteSize parses a strictly positive byte size such as "50GiB", "500MiB", "10GB", or "1048576".
func ParseByteSize(s string) (int64, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("byte size must not be empty")
	}

	idx := 0
	for idx < len(trimmed) && trimmed[idx] >= '0' && trimmed[idx] <= '9' {
		idx++
	}
	if idx == 0 {
		return 0, fmt.Errorf("invalid byte size %q: must be a positive integer with an optional unit", s)
	}

	numPart := trimmed[:idx]
	unitPart := trimmed[idx:]

	mult, ok := byteSizeUnits[unitPart]
	if !ok {
		return 0, fmt.Errorf("invalid byte size %q: unsupported unit %q", s, unitPart)
	}

	val, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte size %q: %w", s, err)
	}
	if val <= 0 {
		return 0, fmt.Errorf("invalid byte size %q: must be greater than zero", s)
	}
	if val > math.MaxInt64/mult {
		return 0, fmt.Errorf("invalid byte size %q: value overflows int64", s)
	}
	return val * mult, nil
}
