// Package turnauth issues short-lived coturn TURN REST credentials without
// exposing endpoint or session identifiers in TURN usernames.
package turnauth

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- coturn's TURN REST API requires HMAC-SHA1 credentials.
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

const (
	DefaultTTL = 10 * time.Minute
	MinTTL     = 2 * time.Minute
	MaxTTL     = 24 * time.Hour
)

// Provider is immutable after construction and safe for concurrent use.
// The shared secret must match coturn's static-auth-secret. It is never
// returned, logged or embedded in an ICE message.
type Provider struct {
	servers  []protocol.ICEServer
	defaults []protocol.ICEServer
	secret   []byte
	ttl      time.Duration
}

// New validates a dynamic TURN configuration. TURN entries must omit static
// credentials so a deployment cannot accidentally mix long-term and REST
// authentication modes. Pure STUN entries remain available to long-lived
// Agents without any expiring credential.
func New(servers []protocol.ICEServer, sharedSecret string, ttl time.Duration) (*Provider, error) {
	if err := validateSecret(sharedSecret); err != nil {
		return nil, err
	}
	if ttl < MinTTL || ttl > MaxTTL {
		return nil, fmt.Errorf("TURN credential TTL must be between %s and %s", MinTTL, MaxTTL)
	}
	configured := cloneServers(servers)
	defaults := make([]protocol.ICEServer, 0, len(configured))
	hasTURN := false
	for index, server := range configured {
		stunURLs := make([]string, 0, len(server.URLs))
		serverHasTURN := false
		for _, value := range server.URLs {
			if isTURNURL(value) {
				hasTURN = true
				serverHasTURN = true
				continue
			}
			stunURLs = append(stunURLs, value)
		}
		if serverHasTURN && (server.Username != "" || server.Credential != "") {
			return nil, fmt.Errorf("ICE server %d must omit static TURN credentials when TURN REST authentication is enabled", index)
		}
		if len(stunURLs) > 0 {
			item := server
			item.URLs = stunURLs
			if serverHasTURN {
				item.Username = ""
				item.Credential = ""
			}
			defaults = append(defaults, item)
		}
	}
	if !hasTURN {
		return nil, errors.New("TURN REST authentication requires at least one turn: or turns: URL")
	}
	return &Provider{
		servers: configured, defaults: defaults,
		secret: []byte(sharedSecret), ttl: ttl,
	}, nil
}

func validateSecret(secret string) error {
	if len(secret) < 32 || len(secret) > 256 {
		return errors.New("TURN shared secret must contain 32..256 bytes")
	}
	if !utf8.ValidString(secret) || secret != strings.TrimSpace(secret) {
		return errors.New("TURN shared secret must be valid UTF-8 without surrounding whitespace")
	}
	for _, value := range secret {
		if unicode.IsControl(value) {
			return errors.New("TURN shared secret must not contain control characters")
		}
	}
	return nil
}

// AgentDefaults returns only non-TURN candidates. A long-lived Agent therefore
// never caches credentials that will expire before its next Viewer arrives.
func (p *Provider) AgentDefaults() []protocol.ICEServer {
	if p == nil {
		return nil
	}
	return cloneServers(p.defaults)
}

// ForEndpoint returns a fresh endpoint-specific ICE snapshot. endpoint is used
// only as HMAC input and never appears in the username or credential.
func (p *Provider) ForEndpoint(endpoint string, now time.Time) ([]protocol.ICEServer, int64) {
	if p == nil || endpoint == "" {
		return nil, 0
	}
	expiresAt := now.UTC().Add(p.ttl).Unix()
	username := p.username(endpoint, expiresAt)
	credentialMAC := hmac.New(sha1.New, p.secret)
	_, _ = credentialMAC.Write([]byte(username))
	credential := base64.StdEncoding.EncodeToString(credentialMAC.Sum(nil))

	servers := cloneServers(p.servers)
	for index := range servers {
		if serverHasTURN(servers[index]) {
			servers[index].Username = username
			servers[index].Credential = credential
		}
	}
	return servers, expiresAt
}

func (p *Provider) username(endpoint string, expiresAt int64) string {
	labelMAC := hmac.New(sha256.New, p.secret)
	_, _ = labelMAC.Write([]byte("openfield-turn-username-v1\x00"))
	_, _ = labelMAC.Write([]byte(strconv.FormatInt(expiresAt, 10)))
	_, _ = labelMAC.Write([]byte{'\x00'})
	_, _ = labelMAC.Write([]byte(endpoint))
	label := base64.RawURLEncoding.EncodeToString(labelMAC.Sum(nil)[:12])
	return strconv.FormatInt(expiresAt, 10) + ":of-" + label
}

func serverHasTURN(server protocol.ICEServer) bool {
	for _, value := range server.URLs {
		if isTURNURL(value) {
			return true
		}
	}
	return false
}

func isTURNURL(value string) bool {
	scheme, _, found := strings.Cut(value, ":")
	return found && (strings.EqualFold(scheme, "turn") || strings.EqualFold(scheme, "turns"))
}

func cloneServers(servers []protocol.ICEServer) []protocol.ICEServer {
	if len(servers) == 0 {
		return nil
	}
	cloned := make([]protocol.ICEServer, len(servers))
	for index, server := range servers {
		cloned[index] = server
		cloned[index].URLs = append([]string(nil), server.URLs...)
	}
	return cloned
}
