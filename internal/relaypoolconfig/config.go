// Package relaypoolconfig defines the strict, non-secret deployment document
// for an explicit Relay Provider pool. It contains only operator aliases and
// protected local references; Provider output and credentials never enter it.
package relaypoolconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
)

const (
	Format       = "openfield-relay-provider-pool"
	Version      = 1
	MaxFileBytes = 32 << 10

	KindBuiltIn       = "built_in"
	KindSignedSidecar = "signed_sidecar"
)

type Entry struct {
	ProviderID   string `json:"providerId"`
	Kind         string `json:"kind"`
	ManifestPath string `json:"manifestPath,omitempty"`
	TrustKeyPath string `json:"trustKeyPath,omitempty"`
}

type Document struct {
	Format            string  `json:"format"`
	Version           int     `json:"version"`
	DefaultProviderID string  `json:"defaultProviderId"`
	Providers         []Entry `json:"providers"`
}

func Validate(document Document) error {
	if document.Format != Format || document.Version != Version ||
		!providerbridge.ValidRelayProviderPoolID(document.DefaultProviderID) ||
		len(document.Providers) < 1 || len(document.Providers) > providerbridge.RelayProviderPoolMaximumEntries {
		return errors.New("Relay Provider pool document contract is invalid")
	}
	seenIDs := make(map[string]struct{}, len(document.Providers))
	seenManifests := make(map[string]struct{}, len(document.Providers))
	builtIn := 0
	defaultFound := false
	previousID := ""
	for _, entry := range document.Providers {
		if !providerbridge.ValidRelayProviderPoolID(entry.ProviderID) || entry.ProviderID <= previousID {
			return errors.New("Relay Provider pool entries must have unique sorted IDs")
		}
		previousID = entry.ProviderID
		if _, duplicate := seenIDs[entry.ProviderID]; duplicate {
			return errors.New("Relay Provider pool ID is duplicated")
		}
		seenIDs[entry.ProviderID] = struct{}{}
		defaultFound = defaultFound || entry.ProviderID == document.DefaultProviderID
		switch entry.Kind {
		case KindBuiltIn:
			builtIn++
			if builtIn > 1 || entry.ManifestPath != "" || entry.TrustKeyPath != "" {
				return errors.New("Relay Provider pool built-in entry is invalid")
			}
		case KindSignedSidecar:
			if !cleanAbsolute(entry.ManifestPath) || !cleanAbsolute(entry.TrustKeyPath) || entry.ManifestPath == entry.TrustKeyPath {
				return errors.New("Relay Provider pool sidecar references are invalid")
			}
			manifestKey := pathKey(entry.ManifestPath)
			if _, duplicate := seenManifests[manifestKey]; duplicate {
				return errors.New("Relay Provider pool manifest is duplicated")
			}
			seenManifests[manifestKey] = struct{}{}
		default:
			return errors.New("Relay Provider pool kind is invalid")
		}
	}
	if !defaultFound {
		return errors.New("Relay Provider pool default is unavailable")
	}
	return nil
}

func Canonical(document Document) ([]byte, error) {
	if err := Validate(document); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, errors.New("encode Relay Provider pool document")
	}
	return append(payload, '\n'), nil
}

func Parse(payload []byte) (Document, error) {
	if len(payload) < 1 || len(payload) > MaxFileBytes || bytes.IndexByte(payload, 0) >= 0 {
		return Document{}, errors.New("Relay Provider pool document is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var document Document
	if err := decoder.Decode(&document); err != nil {
		return Document{}, errors.New("Relay Provider pool JSON is invalid")
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Document{}, errors.New("Relay Provider pool document has trailing data")
	}
	canonical, err := Canonical(document)
	if err != nil {
		return Document{}, err
	}
	if !bytes.Equal(payload, canonical) {
		return Document{}, errors.New("Relay Provider pool document is not canonical")
	}
	document.Providers = append([]Entry(nil), document.Providers...)
	return document, nil
}

func LoadFile(path string) (Document, error) {
	if !cleanAbsolute(strings.TrimSpace(path)) {
		return Document{}, errors.New("Relay Provider pool path must be clean and absolute")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > MaxFileBytes {
		return Document{}, errors.New("Relay Provider pool must be a bounded regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return Document{}, errors.New("Relay Provider pool must be owner-only")
	}
	file, err := os.Open(path)
	if err != nil {
		return Document{}, errors.New("open Relay Provider pool")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return Document{}, errors.New("Relay Provider pool changed while opening")
	}
	payload, err := io.ReadAll(io.LimitReader(file, MaxFileBytes+1))
	if err != nil || len(payload) > MaxFileBytes {
		return Document{}, errors.New("read Relay Provider pool")
	}
	return Parse(payload)
}

func cleanAbsolute(path string) bool {
	return path != "" && filepath.IsAbs(path) && filepath.Clean(path) == path
}

func pathKey(path string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(path)
	}
	return path
}

func SortedProviderIDs(document Document) []string {
	ids := make([]string, len(document.Providers))
	for index, entry := range document.Providers {
		ids[index] = entry.ProviderID
	}
	sort.Strings(ids)
	return ids
}
