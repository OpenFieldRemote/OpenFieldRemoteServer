package securityreview

import (
	"bytes"
	"testing"
	"time"
)

func TestCheckpointIsOpaqueAccountBoundTamperEvidentAndExpiring(t *testing.T) {
	now := time.Date(2026, 7, 27, 16, 0, 0, 0, time.UTC)
	signer, err := newSigner(bytes.NewReader(bytes.Repeat([]byte{7}, 32)), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := signer.Issue("user-owner", 42)
	if err != nil || checkpoint.Version != Version || checkpoint.Token == "" || !checkpoint.ExpiresAt.Equal(now.Add(TokenLifetime)) {
		t.Fatalf("checkpoint=%+v err=%v", checkpoint, err)
	}
	if sequence, ok := signer.Verify(checkpoint.Token, "user-owner"); !ok || sequence != 42 {
		t.Fatalf("sequence=%d ok=%v", sequence, ok)
	}
	if _, ok := signer.Verify(checkpoint.Token, "user-other"); ok {
		t.Fatal("checkpoint crossed account boundary")
	}
	tampered := []byte(checkpoint.Token)
	tampered[len(tampered)-1] ^= 1
	if _, ok := signer.Verify(string(tampered), "user-owner"); ok {
		t.Fatal("tampered checkpoint verified")
	}
	now = checkpoint.ExpiresAt.Add(time.Nanosecond)
	if _, ok := signer.Verify(checkpoint.Token, "user-owner"); ok {
		t.Fatal("expired checkpoint verified")
	}
}
