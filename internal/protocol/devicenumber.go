package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"strconv"
	"strings"
)

// DeviceNumber is the short, typeable form of a stable device ID: nine
// digits, never starting with 0. Every client derives it the same way, so no
// server state is needed. A device ID that already is a nine-digit number is
// its own device number. Shared vectors live in devicenumber_test.go.
func DeviceNumber(deviceID string) string {
	if IsDeviceNumber(deviceID) {
		return deviceID
	}
	sum := sha256.Sum256([]byte("openfield-device-number-v1\n" + deviceID))
	n := 100000000 + binary.BigEndian.Uint64(sum[:8])%900000000
	return strconv.FormatUint(n, 10)
}

// IsDeviceNumber reports whether s is nine ASCII digits without a leading 0.
func IsDeviceNumber(s string) bool {
	return len(s) == 9 && s[0] != '0' && strings.Trim(s, "0123456789") == ""
}

// FormatDeviceNumber groups a device number as "123 456 789".
func FormatDeviceNumber(n string) string {
	if len(n) != 9 {
		return n
	}
	return n[:3] + " " + n[3:6] + " " + n[6:]
}
