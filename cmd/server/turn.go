package main

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turnserver"
)

// Keep existing external providers unchanged. An embedded node uses only
// session leases issued by this process, never a shared or static secret.
func configureTURN(servers []protocol.ICEServer, secret, bundle, rawTTL string, cert *tls.Config) (relay.SessionICEProvider, time.Duration, *turnserver.Server, error) {
	ip := os.Getenv("OPENFIELD_TURN_PUBLIC_IP")
	if ip == "" {
		for _, name := range []string{"LISTEN", "TLS_LISTEN", "TLS_HOST", "RELAY_PORTS", "USER_ALLOCATIONS", "USER_BPS"} {
			if os.Getenv("OPENFIELD_TURN_"+name) != "" {
				return nil, 0, nil, errors.New("embedded TURN settings require OPENFIELD_TURN_PUBLIC_IP")
			}
		}
		provider, ttl, err := configureSessionICE(servers, secret, bundle, rawTTL)
		return provider, ttl, nil, err
	}
	if secret != "" || bundle != "" || os.Getenv("OPENFIELD_RELAY_PROVIDER_POOL_FILE") != "" {
		return nil, 0, nil, errors.New("embedded TURN cannot be combined with a shared secret or provider pool")
	}
	ttl, err := parseTURNCredentialTTL(rawTTL)
	if err != nil {
		return nil, 0, nil, err
	}
	minPort, maxPort, _ := strings.Cut(envOr("OPENFIELD_TURN_RELAY_PORTS", "49160-49259"), "-")
	config := turnserver.Config{
		PublicIP:  net.ParseIP(ip).To4(),
		Listen:    envOr("OPENFIELD_TURN_LISTEN", ":23479"),
		TLSListen: os.Getenv("OPENFIELD_TURN_TLS_LISTEN"),
		TLSHost:   os.Getenv("OPENFIELD_TURN_TLS_HOST"),
		TLS:       cert,
		TTL:       ttl,
		STUN:      servers,
	}
	config.MinPort, _ = strconv.Atoi(minPort)
	config.MaxPort, _ = strconv.Atoi(maxPort)
	config.UserAllocations, _ = strconv.Atoi(envOr("OPENFIELD_TURN_USER_ALLOCATIONS", "16"))
	config.UserBPS, _ = strconv.ParseInt(envOr("OPENFIELD_TURN_USER_BPS", "16000000"), 10, 64)
	node, err := turnserver.New(config)
	return nil, ttl, node, err
}
