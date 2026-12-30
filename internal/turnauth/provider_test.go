package turnauth

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- verifies coturn TURN REST compatibility.
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func TestReadSharedSecretFile(t *testing.T) {
	directory := t.TempDir()
	valid := filepath.Join(directory, "valid")
	if err := os.WriteFile(valid, []byte(testSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadSharedSecretFile(valid); err != nil || got != testSecret {
		t.Fatalf("secret length=%d err=%v", len(got), err)
	}
	for name, payload := range map[string]string{
		"multiline": testSecret + "\nextra\n",
		"short":     "short\n",
		"oversized": strings.Repeat("a", 259),
	} {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSharedSecretFile(path); err == nil {
			t.Errorf("%s secret unexpectedly passed", name)
		}
	}
}

func TestProviderIssuesDistinctCoturnCredentialsWithoutIdentifiers(t *testing.T) {
	provider, err := New([]protocol.ICEServer{
		{URLs: []string{"stun:stun.example.test:3478"}},
		{URLs: []string{"turn:turn.example.test:3478?transport=udp", "turns:turn.example.test:5349"}},
	}, testSecret, DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	agent, agentExpiry := provider.ForEndpoint("agent/session-secret/device-secret", now)
	viewer, viewerExpiry := provider.ForEndpoint("viewer/session-secret/browser-secret", now)
	if agentExpiry != now.Add(DefaultTTL).Unix() || viewerExpiry != agentExpiry {
		t.Fatalf("expiry agent=%d viewer=%d", agentExpiry, viewerExpiry)
	}
	if len(agent) != 2 || len(viewer) != 2 || agent[1].Username == viewer[1].Username || agent[1].Credential == viewer[1].Credential {
		t.Fatalf("endpoint credentials were not distinct: agent=%+v viewer=%+v", agent, viewer)
	}
	for _, identifier := range []string{"agent", "viewer", "session-secret", "device-secret", "browser-secret"} {
		if strings.Contains(agent[1].Username, identifier) || strings.Contains(viewer[1].Username, identifier) {
			t.Fatalf("TURN username exposed %q", identifier)
		}
	}
	if !strings.HasPrefix(agent[1].Username, "1700000600:of-") {
		t.Fatalf("coturn REST username=%q", agent[1].Username)
	}
	wantMAC := hmac.New(sha1.New, []byte(testSecret))
	_, _ = wantMAC.Write([]byte(agent[1].Username))
	wantCredential := base64.StdEncoding.EncodeToString(wantMAC.Sum(nil))
	if agent[1].Credential != wantCredential {
		t.Fatalf("credential=%q want=%q", agent[1].Credential, wantCredential)
	}
	if agent[0].Username != "" || agent[0].Credential != "" {
		t.Fatalf("pure STUN entry received TURN credentials: %+v", agent[0])
	}
}

func TestProviderDefaultsExcludeTURNAndCloneResults(t *testing.T) {
	provider, err := New([]protocol.ICEServer{{
		URLs: []string{"stun:stun.example.test:3478", "turn:turn.example.test:3478"},
	}}, testSecret, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defaults := provider.AgentDefaults()
	if len(defaults) != 1 || len(defaults[0].URLs) != 1 || defaults[0].URLs[0] != "stun:stun.example.test:3478" || defaults[0].Credential != "" {
		t.Fatalf("defaults=%+v", defaults)
	}
	defaults[0].URLs[0] = "stun:mutated.example"
	if got := provider.AgentDefaults()[0].URLs[0]; got != "stun:stun.example.test:3478" {
		t.Fatalf("provider defaults were mutated: %q", got)
	}
	first, _ := provider.ForEndpoint("one", time.Unix(100, 0))
	first[0].URLs[0] = "stun:mutated.example"
	second, _ := provider.ForEndpoint("one", time.Unix(100, 0))
	if second[0].URLs[0] != "stun:stun.example.test:3478" {
		t.Fatalf("provider session servers were mutated: %+v", second)
	}
}

func TestProviderRejectsUnsafeConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		servers []protocol.ICEServer
		secret  string
		ttl     time.Duration
	}{
		{"short secret", []protocol.ICEServer{{URLs: []string{"turn:turn.example"}}}, "short", DefaultTTL},
		{"whitespace secret", []protocol.ICEServer{{URLs: []string{"turn:turn.example"}}}, testSecret + " ", DefaultTTL},
		{"short ttl", []protocol.ICEServer{{URLs: []string{"turn:turn.example"}}}, testSecret, time.Minute},
		{"long ttl", []protocol.ICEServer{{URLs: []string{"turn:turn.example"}}}, testSecret, 25 * time.Hour},
		{"no turn", []protocol.ICEServer{{URLs: []string{"stun:stun.example"}}}, testSecret, DefaultTTL},
		{"static username", []protocol.ICEServer{{URLs: []string{"turn:turn.example"}, Username: "static"}}, testSecret, DefaultTTL},
		{"static password", []protocol.ICEServer{{URLs: []string{"turn:turn.example"}, Credential: "static"}}, testSecret, DefaultTTL},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.servers, test.secret, test.ttl); err == nil {
				t.Fatal("unsafe TURN configuration was accepted")
			}
		})
	}
}
