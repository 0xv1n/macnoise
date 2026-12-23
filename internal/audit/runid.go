package audit

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
)

// ValidateRunID accepts one DNS-safe label. Run IDs also appear in artifact
// names, launch labels, and shell comments, so separators and control bytes
// must not reach modules.
func ValidateRunID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > 63 {
		return errors.New("must be at most 63 characters")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		digit := c >= '0' && c <= '9'
		if letter || digit || c == '-' && i > 0 && i < len(id)-1 {
			continue
		}
		return errors.New("must be one DNS label using ASCII letters, digits, and interior hyphens")
	}
	return nil
}

// GenerateRunID returns a 16-character hex string suitable for correlating
// a macnoise run across audit records and host telemetry.
func GenerateRunID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}
