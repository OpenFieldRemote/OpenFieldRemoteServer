package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
)

// AssistInvite maps a short, human-typeable ID to the host's current signed
// assistance share. The server keeps only a salted digest of the 6-digit
// code; the code itself travels from host to helper out of band and is
// re-verified by the host through the sealed assistance exchange.
type AssistInvite struct {
	ID         string `json:"id"`
	CodeDigest string `json:"codeDigest"`
	// FixedAccess advertises host-side verification over the sealed guest exchange.
	// No reusable code or verifier is disclosed to the relay.
	FixedAccess bool            `json:"fixedAccess,omitempty"`
	Share       AssistanceShare `json:"share"`
}

// AssistInviteIDLength is the length of a short invite ID (40 bits).
const AssistInviteIDLength = 8

// crockford is the Crockford base32 alphabet (no I, L, O, U).
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewAssistInviteID encodes 5 random bytes as 8 Crockford base32 characters.
func NewAssistInviteID(random [5]byte) string {
	var v uint64
	for _, b := range random {
		v = v<<8 | uint64(b)
	}
	out := make([]byte, AssistInviteIDLength)
	for i := AssistInviteIDLength - 1; i >= 0; i-- {
		out[i] = crockford[v&31]
		v >>= 5
	}
	return string(out)
}

// NormalizeAssistInviteID accepts what a person may type: lower case,
// I/L for 1, O for 0, and spaces or dashes. It returns "" when invalid.
func NormalizeAssistInviteID(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(raw) {
		switch r {
		case ' ', '-':
			continue
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		}
		if r > 127 || !strings.ContainsRune(crockford, r) {
			return ""
		}
		b.WriteRune(r)
	}
	if b.Len() != AssistInviteIDLength {
		return ""
	}
	return b.String()
}

// ParseAssistInviteInput accepts a bare ID or a full https://host/a/<ID>
// link. A link must point at host (the selected server's host[:port]).
func ParseAssistInviteInput(raw, host string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "/") {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host != host || u.User != nil || !strings.HasPrefix(u.Path, "/a/") {
			return ""
		}
		raw = strings.TrimPrefix(u.Path, "/a/")
	}
	return NormalizeAssistInviteID(raw)
}

// NormalizeAssistanceCodeInput strips spaces from a typed 6-digit code.
func NormalizeAssistanceCodeInput(raw string) string {
	code := strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
	if len(code) != 6 {
		return ""
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return code
}

// AssistInviteCodeDigest binds a code to one invite ID.
func AssistInviteCodeDigest(id, code string) string {
	sum := sha256.Sum256([]byte("openfield-assist-invite-v1\n" + id + "\n" + code))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// FixedAccessPrefix is sent only inside the encrypted assistance_response.
// It separates a reusable credential from the six-digit temporary code.
const FixedAccessPrefix = "F-"

func ValidFixedAccessCode(code string) bool {
	return (len(code) == 6 && NormalizeAssistanceCodeInput(code) == code) ||
		(len(code) >= 8 && ValidAssistanceCode(FixedAccessPrefix+code))
}

// FixedDeviceID accepts existing stable IDs (including mac-UUID) and
// 9-digit device numbers formatted in groups of three.
func FixedDeviceID(raw string) string {
	id := strings.TrimSpace(raw)
	if len(id) == 11 && id[3] == ' ' && id[7] == ' ' {
		compact := strings.ReplaceAll(id, " ", "")
		if len(compact) == 9 && strings.Trim(compact, "0123456789") == "" {
			return compact
		}
	}
	if len(id) < 3 || len(id) > 64 {
		return ""
	}
	for i, ch := range id {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || (i != 0 && strings.ContainsRune("._-", ch)) {
			continue
		}
		return ""
	}
	return id
}
