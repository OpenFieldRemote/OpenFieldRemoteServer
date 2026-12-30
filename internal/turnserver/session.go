package turnserver

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
	"github.com/pion/turn/v4"
)

type session struct {
	server        *Server
	owner         string
	limiter       *relaylimit.Session
	budget        *budget
	media         budget
	agent, viewer *credential
	expires       int64
	timer         *time.Timer
	closed        bool
}

type credential struct {
	session *session
	ice     protocol.ICEServer
	key     []byte
}

// A budget covers both endpoints across all sessions owned by this account.
// Pion carries opaque DTLS traffic. Rate-limit the aggregate at packet
// boundaries without sleeping in the shared UDP reader.
type budget struct {
	sessions, allocations int // under Server.mu
	mu                    sync.Mutex
	last                  time.Time
	tokens                float64
}

func (b *budget) allow(now time.Time, n int, bps int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	rate := float64(bps) / 8
	burst := max(rate/4, 16<<10)
	if b.last.IsZero() {
		b.tokens = burst
	}
	if now.After(b.last) {
		b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*rate)
		b.last = now
	}
	if float64(n) > b.tokens {
		return false
	}
	b.tokens -= float64(n)
	return true
}

func (p *relayPort) charge(n int) bool {
	l := p.cred.session
	now := time.Now()
	// Native file transfers use the rate-limited WebSocket even when
	// TURN is selected. Apply the configured screen ceiling to the whole
	// opaque TURN stream in addition to the per-account aggregate cap.
	if _, video, _ := l.limiter.Limits(); video > 0 && !l.media.allow(now, n, video) {
		return false
	}
	if !p.budget.allow(now, n, l.server.config.UserBPS) {
		return false
	}
	l.limiter.AddRelay(n)
	return true
}

// OpenTURN is called only after the host's signed session grant. No names,
// addresses or account identifiers appear in the credentials. A caller that
// never requests ICE (e.g. terminal-only) creates no auth state.
func (s *Server) OpenTURN(owner string, limiter *relaylimit.Session) (
	issue func(time.Time) (agent, viewer []protocol.ICEServer, expiresAt int64), revoke func(),
) {
	l := &session{server: s, owner: owner, limiter: limiter}
	return l.issue, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		l.closed = true
		l.revokeLocked()
	}
}

func (l *session) generate() (credential, error) {
	var buf [48]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return credential{}, err
	}
	ice := protocol.ICEServer{
		URLs:       l.server.urls,
		Username:   base64.RawURLEncoding.EncodeToString(buf[:16]),
		Credential: base64.RawURLEncoding.EncodeToString(buf[16:]),
	}
	return credential{session: l, ice: ice, key: turn.GenerateAuthKey(ice.Username, realm, ice.Credential)}, nil
}

func (s *Server) snapshot(c credential) []protocol.ICEServer {
	servers := append([]protocol.ICEServer(nil), s.config.STUN...)
	if c.session != nil {
		servers = append(servers, c.ice)
	}
	for i := range servers {
		servers[i].URLs = append([]string(nil), servers[i].URLs...)
	}
	return servers
}

// Pion retains its ICE agent's server list during an in-place restart. Only
// the Hub's authenticated renewal/restart path may extend a live lease. TURN
// Refresh by itself can never extend it. An expired lease gets new secrets.
func (l *session) issue(now time.Time) ([]protocol.ICEServer, []protocol.ICEServer, int64) {
	s := l.server
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.closed || s.closed {
		return nil, nil, 0
	}
	if l.budget != nil && now.Unix() >= l.expires {
		l.revokeLocked()
	}
	if l.budget == nil {
		agent, err1 := l.generate()
		viewer, err2 := l.generate()
		if err1 != nil || err2 != nil {
			return s.snapshot(credential{}), s.snapshot(credential{}), 0
		}
		l.agent, l.viewer = &agent, &viewer
		s.credentials[agent.ice.Username] = l.agent
		s.credentials[viewer.ice.Username] = l.viewer
		l.budget = s.users[l.owner]
		if l.budget == nil {
			l.budget = &budget{}
			s.users[l.owner] = l.budget
		}
		l.budget.sessions++
	}
	l.expires = now.Add(s.config.TTL).Unix()
	if l.timer != nil {
		l.timer.Stop()
	}
	l.timer = time.AfterFunc(time.Until(time.Unix(l.expires, 0)), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if time.Now().Unix() >= l.expires {
			l.revokeLocked()
		}
	})
	return s.snapshot(*l.agent), s.snapshot(*l.viewer), l.expires
}

func (l *session) revokeLocked() {
	if l.budget == nil {
		return
	}
	s := l.server
	l.timer.Stop()
	delete(s.credentials, l.agent.ice.Username)
	delete(s.credentials, l.viewer.ice.Username)
	for _, p := range s.ports {
		if p.cred.session == l {
			p.closeLocked()
		}
	}
	l.budget.sessions--
	if l.budget.sessions == 0 {
		delete(s.users, l.owner)
	}
	l.budget = nil
	l.agent, l.viewer = nil, nil
}
