// Package operationsnotify projects durable Relay SLO transitions into a
// receiver-specific privacy-minimum wire. It has no Provider selection,
// probing, account, Host, or session authority.
package operationsnotify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const (
	Format       = "openfield-relay-operations-event"
	Version      = 1
	MaxWireBytes = 64 << 10
)

type Event struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	DeliveryID  string    `json:"deliveryId"`
	InstanceRef string    `json:"instanceRef"`
	AlertRef    string    `json:"alertRef"`
	SourceRef   string    `json:"sourceRef"`
	Vantage     string    `json:"vantage"`
	Event       string    `json:"event"`
	AlertKind   string    `json:"alertKind"`
	SLOState    string    `json:"sloState"`
	OccurredAt  time.Time `json:"occurredAt"`
	Resolution  string    `json:"resolution"`
}

// ParseWire strictly validates one canonical operations event. The receiver
// intentionally validates the privacy-minimum wire again instead of trusting
// the sender or accepting future fields implicitly.
func ParseWire(body []byte, deliveryID string) (Event, error) {
	if len(body) == 0 || len(body) > MaxWireBytes || !validPseudonym(deliveryID) {
		return Event{}, errors.New("Relay operations notification wire is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var event Event
	if err := decoder.Decode(&event); err != nil {
		return Event{}, errors.New("Relay operations notification wire is invalid")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Event{}, errors.New("Relay operations notification wire is invalid")
	}
	canonical, err := json.Marshal(event)
	if err != nil || !bytes.Equal(canonical, body) || event.DeliveryID != deliveryID || !validEvent(event) {
		return Event{}, errors.New("Relay operations notification wire is invalid")
	}
	return event, nil
}

func Build(instanceID string, key []byte, source store.RelayOperationsEvent) (Event, []byte, error) {
	if instanceID == "" || len(key) != 32 || source.Sequence < 1 || source.AlertID == "" || source.OccurredAt.IsZero() {
		return Event{}, nil, errors.New("Relay operations notification input is invalid")
	}
	event := Event{
		Format: Format, Version: Version,
		DeliveryID:  pseudonym(key, "delivery", []byte(instanceID), int64Bytes(source.Sequence)),
		InstanceRef: pseudonym(key, "instance", []byte(instanceID)),
		AlertRef:    pseudonym(key, "alert", []byte(instanceID), []byte(source.AlertID)),
		SourceRef:   pseudonym(key, "source", []byte(instanceID), int64Bytes(source.SourceRevision), int64Bytes(source.ScheduleIntervalSeconds), int64Bytes(source.ScheduleDailyBudget)),
		Vantage:     "server", Event: source.EventKind, AlertKind: source.AlertKind, SLOState: source.SLOState,
		OccurredAt: source.OccurredAt.UTC().Truncate(time.Minute), Resolution: source.Resolution,
	}
	if !validEvent(event) {
		return Event{}, nil, errors.New("Relay operations notification event is invalid")
	}
	body, err := json.Marshal(event)
	if err != nil {
		return Event{}, nil, errors.New("encode Relay operations notification")
	}
	return event, body, nil
}

func validEvent(event Event) bool {
	if event.Format != Format || event.Version != Version || event.Vantage != "server" || event.DeliveryID == "" || event.InstanceRef == "" ||
		event.AlertRef == "" || event.SourceRef == "" || event.OccurredAt.IsZero() || event.OccurredAt.Second() != 0 || event.OccurredAt.Nanosecond() != 0 ||
		event.OccurredAt.Location() != time.UTC || !validPseudonym(event.DeliveryID) || !validPseudonym(event.InstanceRef) ||
		!validPseudonym(event.AlertRef) || !validPseudonym(event.SourceRef) ||
		(event.AlertKind != "slo_missing" && event.AlertKind != "evidence_insufficient") {
		return false
	}
	if event.Event == "open" {
		return event.Resolution == "" && (event.AlertKind == "slo_missing" && event.SLOState == "missing" ||
			event.AlertKind == "evidence_insufficient" && event.SLOState == "insufficient")
	}
	if event.Event != "resolved" {
		return false
	}
	return event.Resolution == "meeting" && event.SLOState == "meeting" ||
		event.Resolution == "superseded" && (event.SLOState == "missing" || event.SLOState == "insufficient") ||
		event.Resolution == "source_changed" && event.SLOState == "unknown"
}

func validPseudonym(value string) bool {
	const prefix = "hmac-sha256-"
	if len(value) <= len(prefix) || !bytes.HasPrefix([]byte(value), []byte(prefix)) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value[len(prefix):])
	return err == nil && len(decoded) == sha256.Size
}

func pseudonym(key []byte, domain string, values ...[]byte) string {
	mac := hmac.New(sha256.New, key)
	writeValue(mac, []byte("openfield-relay-operations-notification-v1"))
	writeValue(mac, []byte(domain))
	for _, value := range values {
		writeValue(mac, value)
	}
	return "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

type writer interface{ Write([]byte) (int, error) }

func writeValue(output writer, value []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = output.Write(size[:])
	_, _ = output.Write(value)
}

func int64Bytes(value int64) []byte {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], uint64(value))
	return encoded[:]
}
