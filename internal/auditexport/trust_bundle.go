package auditexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"unicode/utf8"
)

const (
	TrustBundleFormat       = "openfield-audit-trust-bundle"
	TrustBundleVersion      = 1
	MaxTrustBundleBytes     = 32 * 1024
	MaxTrustBundleKeys      = 8
	trustBundleKeySetDomain = "openfield-audit-trust-bundle-v1\x00"
)

// TrustBundle is a deterministic, public-only rotation set. It authenticates
// neither its distributor nor its creation time; operators must compare the
// full KeySetID through an independent channel before adopting it.
type TrustBundle struct {
	Format    string     `json:"format"`
	Version   int        `json:"version"`
	Algorithm string     `json:"algorithm"`
	KeySetID  string     `json:"keySetId"`
	Keys      []TrustKey `json:"keys"`
}

// TrustSet is the normalized result of reading either one legacy public key
// file or one canonical multi-key bundle.
type TrustSet struct {
	SourceFormat string
	KeySetID     string
	Keys         []TrustKey
}

// TrustSetDiff is a deterministic, public-only transition preview. Empty
// CurrentKeySetID means first adoption; CandidateKeySetID is always present.
// It authorizes nothing and carries no signing or persistence semantics.
type TrustSetDiff struct {
	CurrentKeySetID   string   `json:"currentKeySetId"`
	CandidateKeySetID string   `json:"candidateKeySetId"`
	Changed           bool     `json:"changed"`
	AddedKeyIDs       []string `json:"addedKeyIds"`
	RetainedKeyIDs    []string `json:"retainedKeyIds"`
	RemovedKeyIDs     []string `json:"removedKeyIds"`
}

// NewTrustBundle validates, sorts and copies 1..8 public audit trust keys.
func NewTrustBundle(keys []TrustKey) (TrustBundle, error) {
	canonical, err := canonicalTrustKeys(keys)
	if err != nil {
		return TrustBundle{}, err
	}
	keySetID, err := trustKeySetID(canonical)
	if err != nil {
		return TrustBundle{}, err
	}
	return TrustBundle{
		Format: TrustBundleFormat, Version: TrustBundleVersion, Algorithm: SignatureAlgorithm,
		KeySetID: keySetID, Keys: canonical,
	}, nil
}

// DiffTrustKeys compares an optional current set with a required candidate
// set. Both sets are fully revalidated and normalized before comparison.
func DiffTrustKeys(current, candidate []TrustKey) (TrustSetDiff, error) {
	var currentBundle TrustBundle
	var err error
	if len(current) > 0 {
		currentBundle, err = NewTrustBundle(current)
		if err != nil {
			return TrustSetDiff{}, fmt.Errorf("current audit trust set: %w", err)
		}
	}
	candidateBundle, err := NewTrustBundle(candidate)
	if err != nil {
		return TrustSetDiff{}, fmt.Errorf("candidate audit trust set: %w", err)
	}
	currentIDs := make(map[string]struct{}, len(currentBundle.Keys))
	for _, key := range currentBundle.Keys {
		currentIDs[key.KeyID] = struct{}{}
	}
	candidateIDs := make(map[string]struct{}, len(candidateBundle.Keys))
	diff := TrustSetDiff{
		CurrentKeySetID: currentBundle.KeySetID, CandidateKeySetID: candidateBundle.KeySetID,
		AddedKeyIDs: make([]string, 0), RetainedKeyIDs: make([]string, 0), RemovedKeyIDs: make([]string, 0),
	}
	for _, key := range candidateBundle.Keys {
		candidateIDs[key.KeyID] = struct{}{}
		if _, exists := currentIDs[key.KeyID]; exists {
			diff.RetainedKeyIDs = append(diff.RetainedKeyIDs, key.KeyID)
		} else {
			diff.AddedKeyIDs = append(diff.AddedKeyIDs, key.KeyID)
		}
	}
	for _, key := range currentBundle.Keys {
		if _, exists := candidateIDs[key.KeyID]; !exists {
			diff.RemovedKeyIDs = append(diff.RemovedKeyIDs, key.KeyID)
		}
	}
	diff.Changed = diff.CurrentKeySetID != diff.CandidateKeySetID
	return diff, nil
}

// PublicJSON emits the exact canonical portable bundle with one trailing LF.
func (b TrustBundle) PublicJSON() ([]byte, error) {
	if !b.Valid() {
		return nil, errors.New("audit trust bundle is invalid")
	}
	data, err := json.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("encode audit trust bundle: %w", err)
	}
	data = append(data, '\n')
	if len(data) > MaxTrustBundleBytes {
		return nil, errors.New("audit trust bundle exceeds size limit")
	}
	return data, nil
}

// Valid rechecks the exact metadata, ordering, individual key identities and
// whole-set identifier. It does not establish an independent trust source.
func (b TrustBundle) Valid() bool {
	if b.Format != TrustBundleFormat || b.Version != TrustBundleVersion || b.Algorithm != SignatureAlgorithm ||
		len(b.Keys) < 1 || len(b.Keys) > MaxTrustBundleKeys {
		return false
	}
	previous := ""
	for _, key := range b.Keys {
		if !key.Valid() || previous != "" && key.KeyID <= previous {
			return false
		}
		previous = key.KeyID
	}
	expected, err := trustKeySetID(b.Keys)
	return err == nil && b.KeySetID == expected
}

// ParseTrustBundle strictly parses exact canonical bytes. Unknown fields,
// duplicate/reordered keys, non-canonical JSON and a mismatched set ID fail.
func ParseTrustBundle(data []byte) (TrustBundle, error) {
	if len(data) < 1 || len(data) > MaxTrustBundleBytes || !utf8.Valid(data) {
		return TrustBundle{}, errors.New("audit trust bundle size or UTF-8 is invalid")
	}
	var bundle TrustBundle
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return TrustBundle{}, fmt.Errorf("decode audit trust bundle: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return TrustBundle{}, errors.New("audit trust bundle must contain exactly one JSON document")
	}
	canonical, err := json.Marshal(bundle)
	if err != nil {
		return TrustBundle{}, fmt.Errorf("encode parsed audit trust bundle: %w", err)
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(data, canonical) {
		return TrustBundle{}, errors.New("audit trust bundle is not canonical")
	}
	if bundle.Format != TrustBundleFormat || bundle.Version != TrustBundleVersion || bundle.Algorithm != SignatureAlgorithm ||
		len(bundle.Keys) < 1 || len(bundle.Keys) > MaxTrustBundleKeys {
		return TrustBundle{}, errors.New("audit trust bundle metadata is invalid")
	}
	previous := ""
	for index := range bundle.Keys {
		if err := decodeTrustKeyDocument(&bundle.Keys[index]); err != nil {
			return TrustBundle{}, fmt.Errorf("audit trust bundle key %d: %w", index+1, err)
		}
		if previous != "" && bundle.Keys[index].KeyID <= previous {
			return TrustBundle{}, errors.New("audit trust bundle keys must be unique and sorted by key ID")
		}
		previous = bundle.Keys[index].KeyID
	}
	expected, err := trustKeySetID(bundle.Keys)
	if err != nil || bundle.KeySetID != expected {
		return TrustBundle{}, errors.New("audit trust bundle key-set ID does not match its keys")
	}
	return bundle, nil
}

// ReadTrustSet accepts either the existing single-key format or the canonical
// bundle format and always returns a whole-set identifier for comparison.
func ReadTrustSet(path string) (TrustSet, error) {
	data, err := readStrictPublicTrustFile(path)
	if err != nil {
		return TrustSet{}, err
	}
	var header struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return TrustSet{}, fmt.Errorf("decode audit trust material: %w", err)
	}
	switch header.Format {
	case TrustKeyFormat:
		if len(data) > maxAuditKeyFileBytes {
			return TrustSet{}, errors.New("audit trust key file size is invalid")
		}
		var key TrustKey
		if err := decodeStrictKeyJSON(data, &key); err != nil {
			return TrustSet{}, fmt.Errorf("decode audit trust key: %w", err)
		}
		if err := decodeTrustKeyDocument(&key); err != nil {
			return TrustSet{}, err
		}
		keySetID, err := trustKeySetID([]TrustKey{key})
		if err != nil {
			return TrustSet{}, err
		}
		return TrustSet{SourceFormat: TrustKeyFormat, KeySetID: keySetID, Keys: []TrustKey{key}}, nil
	case TrustBundleFormat:
		bundle, err := ParseTrustBundle(data)
		if err != nil {
			return TrustSet{}, err
		}
		return TrustSet{SourceFormat: TrustBundleFormat, KeySetID: bundle.KeySetID, Keys: append([]TrustKey(nil), bundle.Keys...)}, nil
	default:
		return TrustSet{}, errors.New("audit trust material format is unsupported")
	}
}

// WriteTrustBundle creates a new public bundle exclusively and durably. It
// never overwrites an existing path.
func WriteTrustBundle(path string, keys []TrustKey) (TrustBundle, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return TrustBundle{}, errors.New("audit trust bundle output must be a non-empty clean path")
	}
	bundle, err := NewTrustBundle(keys)
	if err != nil {
		return TrustBundle{}, err
	}
	data, err := bundle.PublicJSON()
	if err != nil {
		return TrustBundle{}, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return TrustBundle{}, fmt.Errorf("create audit trust bundle: %w", err)
	}
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return TrustBundle{}, fmt.Errorf("write audit trust bundle: %w", err)
	}
	if err := file.Sync(); err != nil {
		return TrustBundle{}, fmt.Errorf("sync audit trust bundle: %w", err)
	}
	if err := file.Close(); err != nil {
		return TrustBundle{}, fmt.Errorf("close audit trust bundle: %w", err)
	}
	if err := syncParentDirectory(path); err != nil {
		return TrustBundle{}, err
	}
	remove = false
	return bundle, nil
}

func canonicalTrustKeys(keys []TrustKey) ([]TrustKey, error) {
	if len(keys) < 1 || len(keys) > MaxTrustBundleKeys {
		return nil, fmt.Errorf("audit trust bundle requires 1..%d keys", MaxTrustBundleKeys)
	}
	result := append([]TrustKey(nil), keys...)
	for _, key := range result {
		if !key.Valid() {
			return nil, errors.New("audit trust bundle contains an invalid key")
		}
	}
	sort.Slice(result, func(left, right int) bool { return result[left].KeyID < result[right].KeyID })
	for index := 1; index < len(result); index++ {
		if result[index-1].KeyID == result[index].KeyID {
			return nil, errors.New("audit trust bundle contains a duplicate key")
		}
	}
	return result, nil
}

func trustKeySetID(keys []TrustKey) (string, error) {
	publicKeys := make([]TrustKey, len(keys))
	for index, key := range keys {
		_, createdAtOffset := key.CreatedAt.Zone()
		if !key.Valid() || createdAtOffset != 0 {
			return "", errors.New("audit trust key set contains an invalid key")
		}
		publicKeys[index] = key
		publicKeys[index].decoded = nil
	}
	data, err := json.Marshal(publicKeys)
	if err != nil {
		return "", fmt.Errorf("encode audit trust key set: %w", err)
	}
	digest := sha256.Sum256(append([]byte(trustBundleKeySetDomain), data...))
	return "sha256-" + base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func decodeTrustKeyDocument(document *TrustKey) error {
	if document == nil {
		return errors.New("audit trust key metadata is invalid")
	}
	_, createdAtOffset := document.CreatedAt.Zone()
	if document.Format != TrustKeyFormat || document.Version != SigningKeyVersion ||
		document.Algorithm != SignatureAlgorithm || document.CreatedAt.IsZero() || createdAtOffset != 0 {
		return errors.New("audit trust key metadata is invalid")
	}
	publicKey, err := decodeCanonicalBase64URL(document.PublicKey, ed25519.PublicKeySize)
	if err != nil {
		return errors.New("audit trust public key is invalid")
	}
	if expected := keyIDForPublicKey(publicKey); document.KeyID != expected {
		return errors.New("audit trust key ID does not match its public key")
	}
	document.decoded = ed25519.PublicKey(publicKey)
	return nil
}

func readStrictPublicTrustFile(path string) ([]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("audit trust path must be a non-empty clean path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect audit trust file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("audit trust path must be a regular file, not a symlink")
	}
	if info.Size() <= 0 || info.Size() > MaxTrustBundleBytes {
		return nil, errors.New("audit trust file size is invalid")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open audit trust file: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect opened audit trust file: %w", err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, errors.New("audit trust file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxTrustBundleBytes+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errors.New("audit trust file changed or failed while it was read")
	}
	return data, nil
}
