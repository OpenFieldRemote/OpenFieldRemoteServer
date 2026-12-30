package turnauth

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestSecretBundleEnforcesVerifiedRotationAndRetirementWindow(t *testing.T) {
	now := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	bundle, err := NewSecretBundle(10 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	oldActive := bundle.Active
	if status := bundle.Status(); status.Phase != "stable" || status.AcceptedSecrets != 1 {
		t.Fatalf("initial status=%+v", status)
	}
	bundle, err = bundle.Stage(now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	newActive := bundle.Overlap
	if _, err := bundle.Activate(now.Add(2 * time.Minute)); err == nil || !strings.Contains(err.Error(), "turn-check") {
		t.Fatalf("unverified activation err=%v", err)
	}
	if _, err := bundle.MarkOverlapVerified("wrong", now.Add(2*time.Minute)); err == nil {
		t.Fatal("changed overlap was marked verified")
	}
	bundle, err = bundle.MarkOverlapVerified(newActive, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if status := bundle.Status(); status.Phase != "verified" || status.OverlapVerifiedAt == nil {
		t.Fatalf("verified status=%+v", status)
	}
	tampered := bundle
	other, err := NewSecretBundle(10 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tampered.Overlap = other.Active
	if err := tampered.Validate(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("verification/key drift passed: %v", err)
	}
	bundle, err = bundle.Activate(now.Add(3 * time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Active != newActive || bundle.Overlap != oldActive || bundle.RetireNotBefore == nil {
		t.Fatalf("activated bundle changed unsafe fields: %+v", bundle.Status())
	}
	wantRetireAt := now.Add(15 * time.Minute)
	if !bundle.RetireNotBefore.Equal(wantRetireAt) {
		t.Fatalf("retireNotBefore=%s want=%s", bundle.RetireNotBefore, wantRetireAt)
	}
	if _, err := bundle.Retire(wantRetireAt.Add(-time.Second)); err == nil {
		t.Fatal("retiring secret was removed early")
	}
	bundle, err = bundle.Retire(wantRetireAt)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Active != newActive || bundle.Overlap != "" || bundle.Status().Phase != "stable" {
		t.Fatalf("retired bundle=%+v", bundle.Status())
	}
}

func TestSecretBundleStrictParsingAndAtomicFiles(t *testing.T) {
	now := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	bundle, err := NewSecretBundle(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "turn-secrets.json")
	if err := WriteSecretBundleExclusive(path, bundle); err != nil {
		t.Fatal(err)
	}
	if err := WriteSecretBundleExclusive(path, bundle); err == nil {
		t.Fatal("exclusive bundle creation overwrote a file")
	}
	loaded, err := ReadSecretBundleFile(path)
	if err != nil || loaded.Active != bundle.Active {
		t.Fatalf("loaded=%+v err=%v", loaded.Status(), err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v err=%v", info.Mode(), err)
	}
	staged, err := bundle.Stage(now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplaceSecretBundle(path, staged); err != nil {
		t.Fatal(err)
	}
	loaded, err = ReadSecretBundleFile(path)
	if err != nil || loaded.Overlap == "" || loaded.Active != bundle.Active {
		t.Fatalf("replaced=%+v err=%v", loaded.Status(), err)
	}

	valid, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	invalid := [][]byte{
		append(valid, []byte(` {}`)...),
		[]byte(`{"version":1,"credentialTTLSeconds":600,"active":"secret","unknown":true}`),
		[]byte(`{"version":2,"credentialTTLSeconds":600,"active":"0123456789abcdef0123456789abcdef"}`),
		[]byte(`{"version":1,"version":1,"credentialTTLSeconds":600,"active":"0123456789abcdef0123456789abcdef"}`),
		bytesOf('x', MaxSecretBundleBytes+1),
	}
	for index, payload := range invalid {
		if _, err := ParseSecretBundle(payload); err == nil {
			t.Errorf("invalid bundle %d passed", index)
		}
	}
}

func TestBundleProviderHotReloadsActiveAndFailsClosed(t *testing.T) {
	now := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	bundle, err := NewSecretBundle(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "turn-secrets.json")
	if err := WriteSecretBundleExclusive(path, bundle); err != nil {
		t.Fatal(err)
	}
	provider, err := NewBundleProvider([]protocol.ICEServer{{URLs: []string{"turn:turn.example.test:3478"}}}, path, DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	first, firstExpiry := provider.ForEndpoint("viewer", now)
	if len(first) != 1 || firstExpiry == 0 {
		t.Fatalf("first issuance=%+v expiry=%d", first, firstExpiry)
	}
	staged, err := bundle.Stage(now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	staged, err = staged.MarkOverlapVerified(staged.Overlap, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	activated, err := staged.Activate(now.Add(3 * time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplaceSecretBundle(path, activated); err != nil {
		t.Fatal(err)
	}
	second, secondExpiry := provider.ForEndpoint("viewer", now)
	if len(second) != 1 || secondExpiry == 0 || second[0].Credential == first[0].Credential {
		t.Fatalf("hot reload first=%+v second=%+v", first, second)
	}
	if err := os.WriteFile(path, []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if servers, expiresAt := provider.ForEndpoint("viewer", now); servers != nil || expiresAt != 0 {
		t.Fatalf("invalid bundle issued servers=%+v expiry=%d", servers, expiresAt)
	}
}

func TestSyncCoturnSecretDatabaseKeepsExactAcceptedSet(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	bundle, err := NewSecretBundle(DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(t.TempDir(), "turndb")
	const realm = "turn.example.test"
	if err := SyncCoturnSecretDatabase(ctx, databasePath, realm, bundle); err != nil {
		t.Fatal(err)
	}
	assertCoturnSecrets(t, databasePath, realm, []string{bundle.Active})
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO turn_secret (realm, value) VALUES (?, ?)`, realm, "unexpected-secret"); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if err := SyncCoturnSecretDatabase(ctx, databasePath, realm, bundle); err != nil {
		t.Fatal(err)
	}
	assertCoturnSecrets(t, databasePath, realm, []string{bundle.Active})
	staged, err := bundle.Stage(now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := SyncCoturnSecretDatabase(ctx, databasePath, realm, staged); err != nil {
		t.Fatal(err)
	}
	assertCoturnSecrets(t, databasePath, realm, []string{staged.Active, staged.Overlap})
	staged, err = staged.MarkOverlapVerified(staged.Overlap, now.Add(90*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	activated, err := staged.Activate(now.Add(2 * time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := SyncCoturnSecretDatabase(ctx, databasePath, realm, activated); err != nil {
		t.Fatal(err)
	}
	assertCoturnSecrets(t, databasePath, realm, []string{activated.Active, activated.Overlap})
	retired, err := activated.Retire(*activated.RetireNotBefore)
	if err != nil {
		t.Fatal(err)
	}
	if err := SyncCoturnSecretDatabase(ctx, databasePath, realm, retired); err != nil {
		t.Fatal(err)
	}
	assertCoturnSecrets(t, databasePath, realm, []string{retired.Active})
	databaseBytes, err := os.ReadFile(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(databaseBytes, []byte(activated.Overlap)) {
		t.Fatal("retired TURN secret remained recoverable in SQLite pages")
	}
	info, err := os.Stat(databasePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("database mode=%v err=%v", info.Mode(), err)
	}
}

func assertCoturnSecrets(t *testing.T, path, realm string, want []string) {
	t.Helper()
	database, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	rows, err := database.Query(`SELECT value FROM turn_secret WHERE realm = ? ORDER BY value`, realm)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := make(map[string]bool)
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		got[value] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("database secrets=%d want=%d", len(got), len(want))
	}
	for _, value := range want {
		if !got[value] {
			t.Fatal("expected accepted secret was not synchronized")
		}
	}
}

func bytesOf(value byte, count int) []byte {
	payload := make([]byte, count)
	for index := range payload {
		payload[index] = value
	}
	return payload
}
