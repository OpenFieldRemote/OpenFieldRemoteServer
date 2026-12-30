// Package passkey implements OpenField's local WebAuthn relying party. It is
// intentionally server-local: challenges never leave process memory and
// attestation inventory or vendor trust services are not required.
package passkey

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

const (
	Registration             CeremonyKind = "registration"
	Authentication           CeremonyKind = "authentication"
	Reauthentication         CeremonyKind = "reauthentication"
	defaultCeremonyLifetime               = 5 * time.Minute
	defaultChallengeCapacity              = 128
)

type CeremonyKind string

type Ceremony struct {
	Kind       CeremonyKind
	Challenge  string
	RPID       string
	Origin     string
	Binding    string
	UserID     string
	ClientName string
	Name       string
	RemoteIP   string
	UserHandle []byte
	ExpiresAt  time.Time
}

// CeremonyMatch contains only the request properties that a finish endpoint
// must reproduce. Registration names and user handles stay in the stored
// ceremony so the browser cannot replace them after reauthentication.
type CeremonyMatch struct {
	Kind       CeremonyKind
	RPID       string
	Origin     string
	Binding    string
	UserID     string
	ClientName string
	RemoteIP   string
}

type ChallengeStore struct {
	mu       sync.Mutex
	now      func() time.Time
	capacity int
	pending  map[string]Ceremony
}

func NewChallengeStore() *ChallengeStore {
	return &ChallengeStore{now: time.Now, capacity: defaultChallengeCapacity, pending: make(map[string]Ceremony)}
}

func (s *ChallengeStore) Begin(ceremony Ceremony) (Ceremony, error) {
	if ceremony.Kind != Registration && ceremony.Kind != Authentication && ceremony.Kind != Reauthentication || ceremony.RPID == "" || ceremony.Origin == "" {
		return Ceremony{}, errors.New("passkey ceremony is invalid")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Ceremony{}, err
	}
	now := s.now().UTC()
	ceremony.Challenge = base64.RawURLEncoding.EncodeToString(raw[:])
	ceremony.ExpiresAt = now.Add(defaultCeremonyLifetime)
	ceremony.UserHandle = append([]byte(nil), ceremony.UserHandle...)

	s.mu.Lock()
	defer s.mu.Unlock()
	for challenge, pending := range s.pending {
		if !pending.ExpiresAt.After(now) {
			delete(s.pending, challenge)
		}
	}
	if len(s.pending) >= s.capacity {
		return Ceremony{}, errors.New("too many pending passkey ceremonies")
	}
	s.pending[ceremony.Challenge] = ceremony
	return ceremony, nil
}

// Consume deletes a challenge before checking its binding, so a failed or
// replayed finish attempt cannot probe the same ceremony more than once.
func (s *ChallengeStore) Consume(challenge string, match CeremonyMatch) (Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ceremony, ok := s.pending[challenge]
	delete(s.pending, challenge)
	if !ok || !ceremony.ExpiresAt.After(s.now().UTC()) {
		return Ceremony{}, errors.New("passkey challenge is missing or expired")
	}
	if ceremony.Kind != match.Kind || ceremony.RPID != match.RPID || ceremony.Origin != match.Origin || ceremony.Binding != match.Binding || ceremony.UserID != match.UserID ||
		ceremony.ClientName != match.ClientName || ceremony.RemoteIP != match.RemoteIP {
		return Ceremony{}, errors.New("passkey challenge binding does not match")
	}
	ceremony.UserHandle = append([]byte(nil), ceremony.UserHandle...)
	return ceremony, nil
}
