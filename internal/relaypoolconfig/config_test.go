package relaypoolconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validDocument(root string) Document {
	return Document{
		Format: Format, Version: Version, DefaultProviderID: "primary",
		Providers: []Entry{
			{ProviderID: "primary", Kind: KindBuiltIn},
			{ProviderID: "standby", Kind: KindSignedSidecar, ManifestPath: filepath.Join(root, "standby.json"), TrustKeyPath: filepath.Join(root, "trust.json")},
		},
	}
}

func cloneDocument(document Document) Document {
	document.Providers = append([]Entry(nil), document.Providers...)
	return document
}

func TestRelayProviderPoolDocumentCanonicalRoundTrip(t *testing.T) {
	document := validDocument(t.TempDir())
	payload, err := Canonical(document)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(payload)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.DefaultProviderID != "primary" || len(parsed.Providers) != 2 || parsed.Providers[1].ProviderID != "standby" {
		t.Fatalf("parsed=%+v", parsed)
	}
	parsed.Providers[0].ProviderID = "mutated"
	if document.Providers[0].ProviderID != "primary" {
		t.Fatal("parse result aliased input")
	}
	ids := SortedProviderIDs(document)
	ids[0] = "mutated"
	if document.Providers[0].ProviderID != "primary" {
		t.Fatal("sorted IDs aliased document")
	}
}

func TestRelayProviderPoolDocumentRejectsInvalidContracts(t *testing.T) {
	root := t.TempDir()
	base := validDocument(root)
	tests := []Document{
		{},
		func() Document { value := cloneDocument(base); value.Format = "other"; return value }(),
		func() Document { value := cloneDocument(base); value.Version = 2; return value }(),
		func() Document { value := cloneDocument(base); value.DefaultProviderID = "missing"; return value }(),
		func() Document { value := cloneDocument(base); value.Providers = nil; return value }(),
		func() Document {
			value := cloneDocument(base)
			value.Providers[0], value.Providers[1] = value.Providers[1], value.Providers[0]
			return value
		}(),
		func() Document { value := cloneDocument(base); value.Providers[1].ProviderID = "primary"; return value }(),
		func() Document {
			value := cloneDocument(base)
			value.Providers[0].ManifestPath = filepath.Join(root, "unexpected")
			return value
		}(),
		func() Document {
			value := cloneDocument(base)
			value.Providers[1].ManifestPath = "relative"
			return value
		}(),
		func() Document {
			value := cloneDocument(base)
			value.Providers[1].TrustKeyPath = value.Providers[1].ManifestPath
			return value
		}(),
		func() Document { value := cloneDocument(base); value.Providers[1].Kind = "automatic"; return value }(),
		func() Document {
			value := cloneDocument(base)
			value.Providers = append(value.Providers, Entry{ProviderID: "third", Kind: KindBuiltIn})
			return value
		}(),
	}
	for index, document := range tests {
		if err := Validate(document); err == nil {
			t.Errorf("case %d accepted: %+v", index, document)
		}
	}
}

func TestRelayProviderPoolDocumentRejectsNonCanonicalAndAmbiguousJSON(t *testing.T) {
	payload, err := Canonical(validDocument(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	invalid := [][]byte{
		append([]byte(" "), payload...),
		payload[:len(payload)-1],
		append(append([]byte(nil), payload...), '\n'),
		[]byte(strings.Replace(string(payload), `"version":1`, `"version":1,"version":1`, 1)),
		[]byte(strings.Replace(string(payload), `"version":1`, `"version":1,"unknown":true`, 1)),
		append(append([]byte(nil), payload...), []byte(`{}`)...),
		append([]byte(nil), 0),
	}
	for index, candidate := range invalid {
		if _, err := Parse(candidate); err == nil {
			t.Errorf("case %d accepted: %q", index, candidate)
		}
	}
}

func TestRelayProviderPoolLoadFileRequiresOwnerOnlyStableRegularFile(t *testing.T) {
	root := t.TempDir()
	payload, err := Canonical(validDocument(root))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "pool.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if document, err := LoadFile(path); err != nil || document.DefaultProviderID != "primary" {
		t.Fatalf("document=%+v err=%v", document, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("wide pool file was accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(root, "pool-link.json")
	if err := os.Symlink(path, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(symlink); err == nil {
		t.Fatal("symlink pool file was accepted")
	}
	if _, err := LoadFile("relative.json"); err == nil {
		t.Fatal("relative pool path was accepted")
	}
}
