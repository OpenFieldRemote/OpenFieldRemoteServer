package providerbridge

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

type poolRelayProvider struct {
	mu          sync.Mutex
	id          string
	issues      int
	defaults    int
	failAt      int
	err         error
	blockFirst  chan struct{}
	firstCalled chan struct{}
}

func (runtime *poolRelayProvider) ProviderDescriptor() provider.Descriptor {
	return relayTestDescriptor()
}

func (runtime *poolRelayProvider) AgentDefaults(context.Context) (provider.RelayResult, error) {
	runtime.mu.Lock()
	runtime.defaults++
	runtime.mu.Unlock()
	return provider.RelayResult{SchemaVersion: provider.SchemaVersion, Servers: []provider.ICEServer{{URLs: []string{"stun:" + runtime.id + ".example.test:3478"}}}}, runtime.err
}

func (runtime *poolRelayProvider) Issue(ctx context.Context, request provider.RelayRequest) (provider.RelayResult, error) {
	runtime.mu.Lock()
	runtime.issues++
	call := runtime.issues
	fail := runtime.failAt == call
	runtime.mu.Unlock()
	if call == 1 && runtime.firstCalled != nil {
		close(runtime.firstCalled)
	}
	if call == 1 && runtime.blockFirst != nil {
		select {
		case <-runtime.blockFirst:
		case <-ctx.Done():
			return provider.RelayResult{}, provider.ErrUnavailable
		}
	}
	if fail {
		return provider.RelayResult{}, provider.ErrUnavailable
	}
	if runtime.err != nil {
		return provider.RelayResult{}, runtime.err
	}
	return provider.RelayResult{
		SchemaVersion: provider.SchemaVersion,
		Servers: []provider.ICEServer{{
			URLs: []string{"turn:" + runtime.id + ".example.test:3478"}, Username: "temporary-user", Credential: "temporary-password",
		}},
		ExpiresAt: request.RequestedAt.Add(10 * time.Minute),
	}, nil
}

func newPoolTestAdapter(t *testing.T, runtime *poolRelayProvider) *SessionICEAdapter {
	t.Helper()
	adapter, err := NewSessionICEAdapter(runtime)
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

func TestRelayProviderPoolValidatesImmutableEntriesAndSnapshots(t *testing.T) {
	adapter := newPoolTestAdapter(t, &poolRelayProvider{id: "primary"})
	for _, test := range []struct {
		entries []RelayProviderPoolEntry
		active  string
	}{
		{nil, "primary"},
		{[]RelayProviderPoolEntry{{ID: "Primary", Runtime: adapter}}, "Primary"},
		{[]RelayProviderPoolEntry{{ID: "primary"}}, "primary"},
		{[]RelayProviderPoolEntry{{ID: "primary", Runtime: adapter}, {ID: "primary", Runtime: adapter}}, "primary"},
		{[]RelayProviderPoolEntry{{ID: "primary", Runtime: adapter}}, "missing"},
		{[]RelayProviderPoolEntry{{ID: "a", Runtime: adapter}, {ID: "b", Runtime: adapter}, {ID: "c", Runtime: adapter}, {ID: "d", Runtime: adapter}, {ID: "e", Runtime: adapter}}, "a"},
	} {
		if _, err := NewRelayProviderPool(test.entries, test.active); err == nil {
			t.Fatalf("invalid pool accepted: %+v active=%q", test.entries, test.active)
		}
	}
	pool, err := NewRelayProviderPool([]RelayProviderPoolEntry{{ID: "primary", Runtime: adapter}}, "primary")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := pool.Snapshot()
	if snapshot.ActiveID != "primary" || snapshot.Generation != 1 || !snapshot.Available || len(snapshot.IDs) != 1 || snapshot.IDs[0] != "primary" {
		t.Fatalf("snapshot=%+v", snapshot)
	}
	snapshot.IDs[0] = "mutated"
	if current := pool.Snapshot(); current.IDs[0] != "primary" {
		t.Fatalf("snapshot mutation escaped: %+v", current)
	}
	for _, valid := range []string{"a", "region-1", "provider.eu_2", strings.Repeat("a", 32)} {
		if !ValidRelayProviderPoolID(valid) {
			t.Errorf("valid ID rejected: %q", valid)
		}
	}
	for _, invalid := range []string{"", "-a", "a-", "A", "with space", strings.Repeat("a", 33)} {
		if ValidRelayProviderPoolID(invalid) {
			t.Errorf("invalid ID accepted: %q", invalid)
		}
	}
}

func TestRelayProviderPoolDisableFailsClosed(t *testing.T) {
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	runtime := &poolRelayProvider{id: "primary"}
	pool, err := NewRelayProviderPool([]RelayProviderPoolEntry{{ID: "primary", Runtime: newPoolTestAdapter(t, runtime)}}, "primary")
	if err != nil {
		t.Fatal(err)
	}
	pool.Disable()
	if snapshot := pool.Snapshot(); snapshot.Available || snapshot.ActiveID != "primary" || snapshot.Generation != 1 {
		t.Fatalf("disabled snapshot=%+v", snapshot)
	}
	if servers, expiry := pool.ForEndpoint("viewer\x00viewer\x00session\x00negotiation", now); servers != nil || expiry != 0 {
		t.Fatalf("disabled issue=%+v/%d", servers, expiry)
	}
	if defaults := pool.AgentDefaults(); defaults != nil {
		t.Fatalf("disabled defaults=%+v", defaults)
	}
	if status := pool.RuntimeStatus(); status.Configured {
		t.Fatalf("disabled status=%+v", status)
	}
	if _, _, err := pool.Select("primary", 1); !errors.Is(err, ErrRelayProviderPoolUnknownSelection) {
		t.Fatalf("disabled selection err=%v", err)
	}
	called := false
	if err := pool.WithActiveEndpointIssuer(func(EndpointICEIssuer) error { called = true; return nil }); !errors.Is(err, ErrRelayProviderPoolUnknownSelection) || called {
		t.Fatalf("disabled exclusive issuer err=%v called=%v", err, called)
	}
}

func TestRelayProviderPoolUsesOnlyExplicitSelectionWithoutFallback(t *testing.T) {
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	primary := &poolRelayProvider{id: "primary", err: provider.ErrUnavailable}
	standby := &poolRelayProvider{id: "standby"}
	pool, err := NewRelayProviderPool([]RelayProviderPoolEntry{
		{ID: "primary", Runtime: newPoolTestAdapter(t, primary)},
		{ID: "standby", Runtime: newPoolTestAdapter(t, standby)},
	}, "primary")
	if err != nil {
		t.Fatal(err)
	}
	if servers, expiry := pool.ForEndpoint("viewer\x00viewer\x00session\x00negotiation", now); servers != nil || expiry != 0 {
		t.Fatalf("failed primary issued=%+v expiry=%d", servers, expiry)
	}
	if standby.issues != 0 {
		t.Fatalf("standby was called automatically: %d", standby.issues)
	}
	selected, changed, err := pool.Select("standby", 1)
	if err != nil || !changed || selected.ActiveID != "standby" || selected.Generation != 2 {
		t.Fatalf("selection=%+v changed=%v err=%v", selected, changed, err)
	}
	servers, expiry := pool.ForEndpoint("viewer\x00viewer\x00session\x00negotiation", now)
	if len(servers) != 1 || !strings.Contains(servers[0].URLs[0], "standby") || expiry != now.Add(10*time.Minute).Unix() {
		t.Fatalf("standby issued=%+v expiry=%d", servers, expiry)
	}
	if _, _, err := pool.Select("primary", 1); !errors.Is(err, ErrRelayProviderPoolSelectionConflict) {
		t.Fatalf("stale selection err=%v", err)
	}
	selected, changed, err = pool.Select("standby", 2)
	if err != nil || changed || selected.Generation != 2 {
		t.Fatalf("idempotent selection=%+v changed=%v err=%v", selected, changed, err)
	}
	if _, _, err := pool.Select("missing", 2); !errors.Is(err, ErrRelayProviderPoolUnknownSelection) {
		t.Fatalf("unknown selection err=%v", err)
	}
}

func TestRelayProviderPoolPairIsAtomicAndDropsPartialCredentials(t *testing.T) {
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	primary := &poolRelayProvider{id: "primary"}
	pool, err := NewRelayProviderPool([]RelayProviderPoolEntry{{ID: "primary", Runtime: newPoolTestAdapter(t, primary)}}, "primary")
	if err != nil {
		t.Fatal(err)
	}
	agent, agentExpiry, viewer, viewerExpiry := pool.ForEndpointPair(
		"agent\x00device\x00session\x00negotiation", "viewer\x00viewer\x00session\x00negotiation", now)
	if len(agent) != 1 || len(viewer) != 1 || !strings.Contains(agent[0].URLs[0], "primary") ||
		!strings.Contains(viewer[0].URLs[0], "primary") || agentExpiry <= 0 || viewerExpiry <= 0 || primary.issues != 2 {
		t.Fatalf("pair agent=%+v/%d viewer=%+v/%d issues=%d", agent, agentExpiry, viewer, viewerExpiry, primary.issues)
	}

	partial := &poolRelayProvider{id: "partial", failAt: 2}
	partialPool, err := NewRelayProviderPool([]RelayProviderPoolEntry{{ID: "partial", Runtime: newPoolTestAdapter(t, partial)}}, "partial")
	if err != nil {
		t.Fatal(err)
	}
	agent, agentExpiry, viewer, viewerExpiry = partialPool.ForEndpointPair(
		"agent\x00device\x00session\x00negotiation", "viewer\x00viewer\x00session\x00negotiation", now)
	if agent != nil || viewer != nil || agentExpiry != 0 || viewerExpiry != 0 {
		t.Fatalf("partial pair escaped agent=%+v/%d viewer=%+v/%d", agent, agentExpiry, viewer, viewerExpiry)
	}
}

func TestRelayProviderPoolSelectionWaitsForInFlightPair(t *testing.T) {
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	release := make(chan struct{})
	called := make(chan struct{})
	primary := &poolRelayProvider{id: "primary", blockFirst: release, firstCalled: called}
	standby := &poolRelayProvider{id: "standby"}
	pool, err := NewRelayProviderPool([]RelayProviderPoolEntry{
		{ID: "primary", Runtime: newPoolTestAdapter(t, primary)},
		{ID: "standby", Runtime: newPoolTestAdapter(t, standby)},
	}, "primary")
	if err != nil {
		t.Fatal(err)
	}
	pairDone := make(chan []string, 1)
	go func() {
		agent, _, viewer, _ := pool.ForEndpointPair(
			"agent\x00device\x00session\x00negotiation", "viewer\x00viewer\x00session\x00negotiation", now)
		pairDone <- []string{agent[0].URLs[0], viewer[0].URLs[0]}
	}()
	<-called
	selectionDone := make(chan error, 1)
	go func() {
		_, _, err := pool.Select("standby", 1)
		selectionDone <- err
	}()
	select {
	case err := <-selectionDone:
		t.Fatalf("selection crossed in-flight pair: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	urls := <-pairDone
	if !strings.Contains(urls[0], "primary") || !strings.Contains(urls[1], "primary") {
		t.Fatalf("pair mixed selections: %+v", urls)
	}
	if err := <-selectionDone; err != nil {
		t.Fatal(err)
	}
	if snapshot := pool.Snapshot(); snapshot.ActiveID != "standby" || snapshot.Generation != 2 || standby.issues != 0 {
		t.Fatalf("post-switch snapshot=%+v standby issues=%d", snapshot, standby.issues)
	}
}

func TestRelayProviderPoolSelectionWaitsForExclusiveIssuerConsumer(t *testing.T) {
	primary := &poolRelayProvider{id: "primary"}
	standby := &poolRelayProvider{id: "standby"}
	pool, err := NewRelayProviderPool([]RelayProviderPoolEntry{
		{ID: "primary", Runtime: newPoolTestAdapter(t, primary)},
		{ID: "standby", Runtime: newPoolTestAdapter(t, standby)},
	}, "primary")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- pool.WithActiveEndpointIssuer(func(issuer EndpointICEIssuer) error {
			close(started)
			<-release
			servers, _ := issuer("viewer\x00viewer\x00session\x00negotiation", time.Now())
			if len(servers) != 1 || !strings.Contains(servers[0].URLs[0], "primary") {
				return errors.New("exclusive issuer changed provider")
			}
			return nil
		})
	}()
	<-started
	selected := make(chan error, 1)
	go func() {
		_, _, err := pool.Select("standby", 1)
		selected <- err
	}()
	select {
	case err := <-selected:
		t.Fatalf("selection crossed exclusive consumer: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-selected; err != nil {
		t.Fatal(err)
	}
}

func TestRelayProviderPoolGenerationBoundIssuerBlocksSelection(t *testing.T) {
	primary := &poolRelayProvider{id: "primary"}
	standby := &poolRelayProvider{id: "standby"}
	pool, err := NewRelayProviderPoolAtGeneration([]RelayProviderPoolEntry{
		{ID: "primary", Runtime: newPoolTestAdapter(t, primary)},
		{ID: "standby", Runtime: newPoolTestAdapter(t, standby)},
	}, "primary", 41)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- pool.WithActiveEndpointIssuerAtGeneration(func(issuer EndpointICEIssuer, generation uint64, status RelayRuntimeStatus) error {
			if generation != 41 {
				return errors.New("generation changed before callback")
			}
			if !status.Configured {
				return errors.New("generation-bound status is unavailable")
			}
			close(started)
			<-release
			servers, _ := issuer("viewer\x00viewer\x00session\x00monitor", time.Now())
			if len(servers) != 1 || !strings.Contains(servers[0].URLs[0], "primary") {
				return errors.New("generation-bound issuer changed provider")
			}
			return nil
		})
	}()
	<-started
	selected := make(chan error, 1)
	go func() {
		_, _, selectErr := pool.Select("standby", 41)
		selected <- selectErr
	}()
	select {
	case selectErr := <-selected:
		t.Fatalf("selection crossed generation-bound consumer: %v", selectErr)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-selected; err != nil {
		t.Fatal(err)
	}
	if snapshot := pool.Snapshot(); snapshot.ActiveID != "standby" || snapshot.Generation != 42 {
		t.Fatalf("post-switch snapshot=%+v", snapshot)
	}
}
