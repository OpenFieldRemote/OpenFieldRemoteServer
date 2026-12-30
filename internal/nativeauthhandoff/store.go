package nativeauthhandoff

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
)

const (
	Lifetime       = 2 * time.Minute
	PollInterval   = 2 * time.Second
	MaxPending     = 128
	MaxPerSource   = 5
	maxUsername    = 80
	maxClientName  = 80
	maxSourceBytes = 128
)

var (
	ErrInvalid         = errors.New("invalid native authentication handoff")
	ErrCapacity        = errors.New("native authentication handoff capacity reached")
	ErrNotFound        = errors.New("native authentication handoff not found")
	ErrExpired         = errors.New("native authentication handoff expired")
	ErrPending         = errors.New("native authentication handoff pending")
	ErrDenied          = errors.New("native authentication handoff denied")
	ErrAccountMismatch = errors.New("native authentication handoff account mismatch")
	ErrRecentRequired  = errors.New("native authentication handoff requires recent authentication")
)

var allowedRecentMethods = map[string]struct{}{
	"password": {}, "passkey": {}, "totp": {}, "oidc": {},
}

type Created struct {
	ID            string
	PollToken     string
	Username      string
	ClientName    string
	Operation     string
	Intent        nativeauthscope.Intent
	IntentDigest  string
	RequireRecent bool
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

type Public struct {
	ID            string
	Username      string
	ClientName    string
	Operation     string
	Intent        nativeauthscope.Intent
	IntentDigest  string
	RequireRecent bool
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

type Consumed struct {
	Username            string
	UserID              string
	ClientName          string
	Operation           string
	Intent              nativeauthscope.Intent
	IntentDigest        string
	RequireRecent       bool
	BrowserSessionToken string
	BrowserSource       string
	RecentMethod        string
}

type state uint8

const (
	statePending state = iota
	stateApproved
	stateDenied
)

type entry struct {
	public              Public
	pollHash            [sha256.Size]byte
	source              string
	state               state
	userID              string
	browserSessionToken string
	browserSource       string
	recentMethod        string
}

type Store struct {
	mu      sync.Mutex
	entries map[string]entry
	now     func() time.Time
	random  io.Reader
}

func NewStore() *Store {
	return &Store{entries: make(map[string]entry), now: time.Now, random: rand.Reader}
}

func (s *Store) Create(username, clientName, operation, source string, requireRecent bool) (Created, error) {
	intent := nativeauthscope.Intent{Version: nativeauthscope.IntentVersion}
	if operation != "account-status" && operation != "devices" {
		intent.DeviceID = "legacy-device"
	}
	switch operation {
	case "port-forward":
		intent.Port = 1
	case "file-get", "file-put", "directory-get", "directory-put":
		intent.Name = "legacy"
	case "wake":
		intent.TargetID = "AAAAAAAAAAAAAAAAAAAAAA"
	}
	return s.CreateIntent(username, clientName, operation, intent, source, requireRecent)
}

func (s *Store) CreateIntent(username, clientName, operation string, intent nativeauthscope.Intent, source string, requireRecent bool) (Created, error) {
	intentDigest, intentErr := nativeauthscope.DigestIntent(operation, intent)
	if s == nil || !validText(username, maxUsername) || !validText(clientName, maxClientName) ||
		!validText(source, maxSourceBytes) || !validOperation(operation) || intentErr != nil {
		return Created{}, ErrInvalid
	}
	username = strings.TrimSpace(username)
	clientName = strings.TrimSpace(clientName)
	operation = strings.TrimSpace(operation)
	source = strings.TrimSpace(source)
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	if len(s.entries) >= MaxPending {
		return Created{}, ErrCapacity
	}
	perSource := 0
	for _, item := range s.entries {
		if item.source == source {
			perSource++
		}
	}
	if perSource >= MaxPerSource {
		return Created{}, ErrCapacity
	}
	id, err := randomToken(s.random, 16)
	if err != nil {
		return Created{}, err
	}
	pollToken, err := randomToken(s.random, 32)
	if err != nil {
		return Created{}, err
	}
	if _, exists := s.entries[id]; exists {
		return Created{}, ErrCapacity
	}
	created := Created{
		ID: id, PollToken: pollToken, Username: username, ClientName: clientName,
		Operation: operation, Intent: intent, IntentDigest: intentDigest,
		RequireRecent: requireRecent, CreatedAt: now, ExpiresAt: now.Add(Lifetime),
	}
	s.entries[id] = entry{
		public: Public{ID: id, Username: username, ClientName: clientName, Operation: operation,
			Intent: intent, IntentDigest: intentDigest,
			RequireRecent: requireRecent, CreatedAt: created.CreatedAt, ExpiresAt: created.ExpiresAt},
		pollHash: sha256.Sum256([]byte(pollToken)), source: source, state: statePending,
	}
	return created, nil
}

func (s *Store) Lookup(id string) (Public, error) {
	if s == nil || !validToken(id, 16) {
		return Public{}, ErrNotFound
	}
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.entries[id]
	if !ok {
		return Public{}, ErrNotFound
	}
	if !now.Before(item.public.ExpiresAt) {
		delete(s.entries, id)
		return Public{}, ErrExpired
	}
	if item.state == stateDenied {
		return Public{}, ErrDenied
	}
	return item.public, nil
}

func (s *Store) Approve(id, username, userID, browserSessionToken, browserSource, recentMethod string) error {
	if s == nil || !validToken(id, 16) || !validText(username, maxUsername) ||
		!validText(userID, 192) || !validText(browserSessionToken, 256) || !validText(browserSource, maxSourceBytes) {
		return ErrInvalid
	}
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.entries[id]
	if !ok {
		return ErrNotFound
	}
	if !now.Before(item.public.ExpiresAt) {
		delete(s.entries, id)
		return ErrExpired
	}
	if item.state == stateDenied {
		return ErrDenied
	}
	if item.state != statePending {
		return ErrInvalid
	}
	if !strings.EqualFold(strings.TrimSpace(username), item.public.Username) {
		return ErrAccountMismatch
	}
	recentMethod = strings.TrimSpace(recentMethod)
	if item.public.RequireRecent {
		if _, ok := allowedRecentMethods[recentMethod]; !ok {
			return ErrRecentRequired
		}
	} else if recentMethod != "" {
		if _, ok := allowedRecentMethods[recentMethod]; !ok {
			return ErrInvalid
		}
	}
	item.state = stateApproved
	item.userID = strings.TrimSpace(userID)
	item.browserSessionToken = strings.TrimSpace(browserSessionToken)
	item.browserSource = strings.TrimSpace(browserSource)
	item.recentMethod = recentMethod
	s.entries[id] = item
	return nil
}

func (s *Store) Deny(id, username string) error {
	if s == nil || !validToken(id, 16) || !validText(username, maxUsername) {
		return ErrInvalid
	}
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.entries[id]
	if !ok {
		return ErrNotFound
	}
	if !now.Before(item.public.ExpiresAt) {
		delete(s.entries, id)
		return ErrExpired
	}
	if !strings.EqualFold(strings.TrimSpace(username), item.public.Username) {
		return ErrAccountMismatch
	}
	if item.state != statePending {
		return ErrInvalid
	}
	item.state = stateDenied
	s.entries[id] = item
	return nil
}

func (s *Store) Consume(id, pollToken, source string) (Consumed, error) {
	if s == nil || !validToken(id, 16) || !validToken(pollToken, 32) || !validText(source, maxSourceBytes) {
		return Consumed{}, ErrNotFound
	}
	now := s.now().UTC()
	pollHash := sha256.Sum256([]byte(pollToken))
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.entries[id]
	if !ok || subtle.ConstantTimeCompare(pollHash[:], item.pollHash[:]) != 1 || strings.TrimSpace(source) != item.source {
		return Consumed{}, ErrNotFound
	}
	if !now.Before(item.public.ExpiresAt) {
		delete(s.entries, id)
		return Consumed{}, ErrExpired
	}
	switch item.state {
	case statePending:
		return Consumed{}, ErrPending
	case stateDenied:
		delete(s.entries, id)
		return Consumed{}, ErrDenied
	case stateApproved:
		delete(s.entries, id)
		return Consumed{
			Username: item.public.Username, UserID: item.userID, ClientName: item.public.ClientName,
			Operation: item.public.Operation, Intent: item.public.Intent, IntentDigest: item.public.IntentDigest,
			RequireRecent:       item.public.RequireRecent,
			BrowserSessionToken: item.browserSessionToken, BrowserSource: item.browserSource,
			RecentMethod: item.recentMethod,
		}, nil
	default:
		return Consumed{}, ErrInvalid
	}
}

func (s *Store) pruneLocked(now time.Time) {
	for id, item := range s.entries {
		if !now.Before(item.public.ExpiresAt) {
			delete(s.entries, id)
		}
	}
}

func randomToken(source io.Reader, size int) (string, error) {
	value := make([]byte, size)
	if _, err := io.ReadFull(source, value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func validToken(value string, size int) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validOperation(value string) bool {
	return nativeauthscope.ValidOperation(value)
}

func validText(value string, maximum int) bool {
	value = strings.TrimSpace(value)
	if value == "" || len([]rune(value)) > maximum {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}
