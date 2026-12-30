// Package securitynotify projects an explicit allowlist of append-only audit
// records into a privacy-minimum operational notification. It never exports
// raw identifiers, audit metadata, IP addresses, names, or archive sequences.
package securitynotify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountactivity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const (
	Format  = "openfield-security-event-batch"
	Version = 1
)

type Event struct {
	OccurredAt time.Time `json:"occurredAt"`
	Scope      string    `json:"scope"`
	SubjectRef string    `json:"subjectRef"`
	Category   string    `json:"category"`
	Code       string    `json:"code"`
	Outcome    string    `json:"outcome"`
}

type Batch struct {
	Format      string  `json:"format"`
	Version     int     `json:"version"`
	BatchID     string  `json:"batchId"`
	InstanceRef string  `json:"instanceRef"`
	Events      []Event `json:"events"`
}

var actorActions = stringSet(accountactivity.ActorAuditActions())
var targetActions = stringSet(accountactivity.TargetAuditActions())

// BuildBatch creates deterministic bytes for one continuous internal archive
// page. A retry of the same page and endpoint key therefore has the same
// Idempotency-Key even though sequence values are never exported.
func BuildBatch(instanceID string, pseudonymKey []byte, entries []store.AuditArchiveEntry) (Batch, []byte, error) {
	if instanceID == "" || len(pseudonymKey) != 32 || len(entries) == 0 || len(entries) > 100 {
		return Batch{}, nil, errors.New("security notification batch input is invalid")
	}
	for index, entry := range entries {
		if entry.Sequence < 1 || index > 0 && entry.Sequence != entries[index-1].Sequence+1 {
			return Batch{}, nil, errors.New("security notification archive page is not continuous")
		}
	}
	batch := Batch{
		Format: Format, Version: Version,
		BatchID:     pseudonym(pseudonymKey, "batch", instanceID, int64Bytes(entries[0].Sequence), int64Bytes(entries[len(entries)-1].Sequence)),
		InstanceRef: pseudonym(pseudonymKey, "instance", instanceID),
		Events:      make([]Event, 0, len(entries)),
	}
	for _, entry := range entries {
		if event, ok := projectEvent(instanceID, pseudonymKey, entry.Event); ok {
			batch.Events = append(batch.Events, event)
		}
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return Batch{}, nil, errors.New("encode security notification batch")
	}
	return batch, body, nil
}

func projectEvent(instanceID string, key []byte, audit store.AuditEvent) (Event, bool) {
	if audit.OccurredAt.IsZero() || audit.Action == "auth.security_activity_review" {
		return Event{}, false
	}
	// Only a committed erasure creates an external follow-up obligation. Failed
	// approval attempts remain in the authoritative audit log and are never
	// confused with a deletion-workflow trigger.
	if audit.Action == "team.user.erasure_apply" && audit.Outcome != "success" {
		return Event{}, false
	}
	subjectID := ""
	if actorActions[audit.Action] && audit.ActorType == "user" && audit.ActorID != "" {
		subjectID = audit.ActorID
	} else if targetActions[audit.Action] && audit.TargetType == "user" && audit.TargetID != "" {
		subjectID = audit.TargetID
	}
	if subjectID != "" {
		timeline, err := accountactivity.Project([]accountactivity.RawEvent{{
			OccurredAt: audit.OccurredAt, Action: audit.Action, Outcome: audit.Outcome,
		}}, 1)
		if err != nil || len(timeline.Events) != 1 || timeline.Events[0].Level != accountactivity.LevelReview {
			return Event{}, false
		}
		projected := timeline.Events[0]
		return Event{
			OccurredAt: audit.OccurredAt.UTC(), Scope: "account",
			SubjectRef: pseudonym(key, "account", instanceID, subjectID),
			Category:   projected.Category, Code: projected.Code, Outcome: projected.Outcome,
		}, true
	}
	if audit.Action == "session.authorize" && audit.Outcome == "denied" && audit.TargetType == "device" && audit.TargetID != "" {
		return Event{
			OccurredAt: audit.OccurredAt.UTC(), Scope: "device",
			SubjectRef: pseudonym(key, "device", instanceID, audit.TargetID),
			Category:   "remote_access", Code: "authorization_denied", Outcome: "denied",
		}, true
	}
	return Event{}, false
}

func pseudonym(key []byte, domain string, values ...any) string {
	mac := hmac.New(sha256.New, key)
	writeLengthValue(mac, []byte("openfield-security-notification-v1"))
	writeLengthValue(mac, []byte(domain))
	for _, value := range values {
		switch typed := value.(type) {
		case string:
			writeLengthValue(mac, []byte(typed))
		case []byte:
			writeLengthValue(mac, typed)
		}
	}
	return "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

type hashWriter interface{ Write([]byte) (int, error) }

func writeLengthValue(writer hashWriter, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = writer.Write(length[:])
	_, _ = writer.Write(value)
}

func int64Bytes(value int64) []byte {
	var data [8]byte
	binary.BigEndian.PutUint64(data[:], uint64(value))
	return data[:]
}

func stringSet(values []string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}
