// Package remoteactivity projects authoritative Relay audit facts into a
// resource-scoped, privacy-bounded remote access history.
package remoteactivity

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

const (
	Version   = 2
	MaxEvents = 50
)

const (
	KindSession = "session"
	KindAttempt = "attempt"

	StatusCompleted = "completed"
	StatusUnclosed  = "unclosed"
	StatusDenied    = "denied"
)

var validRelations = map[string]bool{
	"self": true, "other_account": true, "guest": true, "unassigned_controller": true,
}

// RawEvent contains only fields the storage layer has already scoped and
// minimized. Session, Viewer, user, audit and network identifiers are absent.
type RawEvent struct {
	OccurredAt         time.Time
	EndedAt            *time.Time
	Kind               string
	DeviceName         string
	DeviceState        string
	ControllerRelation string
	Authorization      string
	Mode               string
	Capabilities       []string
	NewSinceReview     bool
}

type Event struct {
	OccurredAt         time.Time  `json:"occurredAt"`
	EndedAt            *time.Time `json:"endedAt,omitempty"`
	Kind               string     `json:"kind"`
	Status             string     `json:"status"`
	DeviceName         string     `json:"deviceName"`
	DeviceState        string     `json:"deviceState"`
	ControllerRelation string     `json:"controllerRelation"`
	Authorization      string     `json:"authorization"`
	Mode               string     `json:"mode"`
	Capabilities       []string   `json:"capabilities"`
	DurationSeconds    *int64     `json:"durationSeconds,omitempty"`
	NeedsReview        bool       `json:"needsReview"`
}

type Timeline struct {
	Version int     `json:"version"`
	Events  []Event `json:"events"`
	HasMore bool    `json:"hasMore"`
}

// Project validates newest-first, already-scoped facts. Any unknown enum,
// malformed capability set or impossible time fails the whole projection.
func Project(raw []RawEvent, limit int) (Timeline, error) {
	if limit < 1 || limit > MaxEvents || len(raw) > limit+1 {
		return Timeline{}, errors.New("invalid remote activity bounds")
	}
	timeline := Timeline{Version: Version, Events: make([]Event, 0, min(len(raw), limit)), HasMore: len(raw) > limit}
	previous := time.Time{}
	for index, item := range raw {
		if index == limit {
			break
		}
		name := strings.TrimSpace(item.DeviceName)
		if item.OccurredAt.IsZero() || (!previous.IsZero() && item.OccurredAt.After(previous)) || name == "" || utf8.RuneCountInString(name) > 80 || name != item.DeviceName {
			return Timeline{}, errors.New("invalid remote activity identity or ordering")
		}
		if item.DeviceState != "active" && item.DeviceState != "revoked" {
			return Timeline{}, errors.New("invalid remote activity device state")
		}
		if !validRelations[item.ControllerRelation] ||
			(item.Authorization != protocol.AuthorizationDeviceTrust && item.Authorization != protocol.AuthorizationAssistance) ||
			(item.Mode != "watch" && item.Mode != "control") {
			return Timeline{}, errors.New("invalid remote activity classification")
		}
		event := Event{
			OccurredAt: item.OccurredAt.UTC(), Kind: item.Kind, DeviceName: name,
			DeviceState: item.DeviceState, ControllerRelation: item.ControllerRelation,
			Authorization: item.Authorization, Mode: item.Mode, Capabilities: []string{},
		}
		switch item.Kind {
		case KindSession:
			capabilities, valid := protocol.NormalizeCapabilities(item.Capabilities)
			if !valid || len(capabilities) != len(item.Capabilities) {
				return Timeline{}, errors.New("invalid remote activity capabilities")
			}
			for capabilityIndex := range capabilities {
				if capabilities[capabilityIndex] != item.Capabilities[capabilityIndex] {
					return Timeline{}, errors.New("non-canonical remote activity capabilities")
				}
			}
			event.Capabilities = append([]string(nil), capabilities...)
			if item.EndedAt == nil {
				event.Status = StatusUnclosed
				event.NeedsReview = item.NewSinceReview
				break
			}
			ended := item.EndedAt.UTC()
			if ended.Before(item.OccurredAt) {
				return Timeline{}, errors.New("invalid remote activity duration")
			}
			duration := int64(ended.Sub(item.OccurredAt) / time.Second)
			event.EndedAt, event.DurationSeconds, event.Status = &ended, &duration, StatusCompleted
		case KindAttempt:
			if item.EndedAt != nil || len(item.Capabilities) != 0 {
				return Timeline{}, errors.New("invalid denied remote activity attempt")
			}
			event.Status = StatusDenied
			event.NeedsReview = item.NewSinceReview
		default:
			return Timeline{}, errors.New("invalid remote activity kind")
		}
		timeline.Events = append(timeline.Events, event)
		previous = item.OccurredAt
	}
	return timeline, nil
}
