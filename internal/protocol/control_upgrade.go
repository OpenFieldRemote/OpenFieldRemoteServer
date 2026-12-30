package protocol

import "slices"

// WithControl adds only input authority to an existing desktop. It rejects
// tool-only and duplicate grants and never mutates the original capability set.
func WithControl(caps []string) ([]string, bool) {
	return NormalizeCapabilities(append(slices.Clone(caps), CapabilityControl))
}
