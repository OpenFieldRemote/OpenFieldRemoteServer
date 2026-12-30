package turnauth

import (
	"errors"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

// BundleProvider reloads the active issuer from an atomically replaced secret
// bundle for every issuance. A missing, malformed, or TTL-mismatched bundle
// fails closed for new TURN credentials; existing WebRTC sessions are not
// touched. Agent defaults are secret-free and remain stable.
type BundleProvider struct {
	servers  []protocol.ICEServer
	defaults []protocol.ICEServer
	path     string
	ttl      time.Duration
}

func NewBundleProvider(servers []protocol.ICEServer, path string, ttl time.Duration) (*BundleProvider, error) {
	bundle, err := ReadSecretBundleFile(path)
	if err != nil {
		return nil, err
	}
	if bundle.CredentialTTL() != ttl {
		return nil, errors.New("TURN secret bundle credential TTL does not match OPENFIELD_TURN_CREDENTIAL_TTL")
	}
	provider, err := New(servers, bundle.Active, ttl)
	if err != nil {
		return nil, err
	}
	return &BundleProvider{
		servers: cloneServers(servers), defaults: provider.AgentDefaults(), path: path, ttl: ttl,
	}, nil
}

func (p *BundleProvider) AgentDefaults() []protocol.ICEServer {
	if p == nil {
		return nil
	}
	return cloneServers(p.defaults)
}

func (p *BundleProvider) ForEndpoint(endpoint string, now time.Time) ([]protocol.ICEServer, int64) {
	if p == nil || endpoint == "" {
		return nil, 0
	}
	bundle, err := ReadSecretBundleFile(p.path)
	if err != nil || bundle.CredentialTTL() != p.ttl {
		return nil, 0
	}
	provider, err := New(p.servers, bundle.Active, p.ttl)
	if err != nil {
		return nil, 0
	}
	return provider.ForEndpoint(endpoint, now)
}
