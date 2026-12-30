package identity

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestEmailCredentialSeed(t *testing.T) {
	first, err := EmailCredentialSeed()
	if err != nil {
		t.Fatal(err)
	}
	next, err := EmailCredentialSeed()
	if err != nil {
		t.Fatal(err)
	}
	if first.Iterations != defaultIterations || len(first.Salt) != 16 || len(first.Digest) != sha256.Size || bytes.Equal(first.Salt, next.Salt) || bytes.Equal(first.Digest, next.Digest) {
		t.Fatal("passwordless account fields must be independent random values with normal verification cost")
	}
}
