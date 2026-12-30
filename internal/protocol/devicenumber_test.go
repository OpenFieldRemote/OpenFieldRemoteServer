package protocol

import "testing"

// Shared vectors: the macOS (Swift) and Android (Java) clients must produce
// the same numbers.
var deviceNumberVectors = []struct{ id, number string }{
	{"mac-3f1c2a9e-8b7d-4e21-9c55-0a6f2d4b7e10", "549417035"},
	{"studio-mac.local", "495619845"},
	{"lab-mac", "793767033"},
	{"123456789", "123456789"},
	{"012345678", "562982475"},
}

func TestDeviceNumberVectors(t *testing.T) {
	for _, v := range deviceNumberVectors {
		if got := DeviceNumber(v.id); got != v.number {
			t.Errorf("DeviceNumber(%q) = %s, want %s", v.id, got, v.number)
		}
		if !IsDeviceNumber(v.number) {
			t.Errorf("%s is not a device number", v.number)
		}
	}
	if FormatDeviceNumber("549417035") != "549 417 035" {
		t.Fatal("format")
	}
	if FixedDeviceID("549 417 035") != "549417035" {
		t.Fatal("grouped input is not accepted")
	}
}
