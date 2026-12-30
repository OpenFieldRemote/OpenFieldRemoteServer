package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
)

const relayProviderSelectionMaximumRevision int64 = 1<<53 - 1

const (
	relayProviderSelectionRepairActor  = "offline-admin"
	relayProviderSelectionRepairAction = "provider.relay_selection_repair"
)

var (
	ErrRelayProviderSelectionConflict    = errors.New("Relay Provider selection revision changed")
	ErrRelayProviderSelectionUnavailable = errors.New("Relay Provider selection is unavailable")
)

type RelayProviderSelection struct {
	ProviderID string `json:"providerId"`
	Revision   int64  `json:"revision"`
}

type RelayProviderSelectionInspection struct {
	RelayProviderSelection
	Available bool `json:"available"`
}

// InspectRelayProviderSelection reports whether the structurally valid
// persisted selection still exists in one exact immutable deployment pool. It
// never creates or changes a selection and never calls a Provider.
func (s *Store) InspectRelayProviderSelection(ctx context.Context, availableIDs []string) (RelayProviderSelectionInspection, error) {
	if s == nil || s.db == nil {
		return RelayProviderSelectionInspection{}, ErrRelayProviderSelectionUnavailable
	}
	available, err := validateRelayProviderSelectionAvailableIDs(availableIDs)
	if err != nil {
		return RelayProviderSelectionInspection{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return RelayProviderSelectionInspection{}, err
	}
	defer tx.Rollback()
	selection, updatedBy, err := readRelayProviderSelection(ctx, tx)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !validStoredRelayProviderSelection(selection, updatedBy) {
		return RelayProviderSelectionInspection{}, ErrRelayProviderSelectionUnavailable
	}
	if err != nil {
		return RelayProviderSelectionInspection{}, err
	}
	if err := tx.Commit(); err != nil {
		return RelayProviderSelectionInspection{}, err
	}
	_, exists := available[selection.ProviderID]
	return RelayProviderSelectionInspection{RelayProviderSelection: selection, Available: exists}, nil
}

// RepairRemovedRelayProviderSelection performs the only supported offline
// repair: a structurally valid active ID that has been removed from the exact
// deployment pool may be replaced after the operator confirms its ID and
// revision. A still-available selection must use the authenticated online CAS
// path instead. The repair and its privacy-minimal audit are one transaction.
func (s *Store) RepairRemovedRelayProviderSelection(
	ctx context.Context,
	availableIDs []string,
	providerID, expectedCurrentProviderID string,
	expectedRevision int64,
) (RelayProviderSelection, error) {
	if s == nil || s.db == nil || !providerbridge.ValidRelayProviderPoolID(expectedCurrentProviderID) ||
		expectedRevision < 1 || expectedRevision > relayProviderSelectionMaximumRevision {
		return RelayProviderSelection{}, ErrRelayProviderSelectionUnavailable
	}
	available, err := validateRelayProviderSelectionInputs(availableIDs, providerID)
	if err != nil {
		return RelayProviderSelection{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RelayProviderSelection{}, err
	}
	defer tx.Rollback()
	current, currentUpdatedBy, err := readRelayProviderSelection(ctx, tx)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !validStoredRelayProviderSelection(current, currentUpdatedBy) {
		return RelayProviderSelection{}, ErrRelayProviderSelectionUnavailable
	}
	if err != nil {
		return RelayProviderSelection{}, err
	}
	if current.ProviderID != expectedCurrentProviderID || current.Revision != expectedRevision {
		return RelayProviderSelection{}, ErrRelayProviderSelectionConflict
	}
	if _, stillAvailable := available[current.ProviderID]; stillAvailable || current.ProviderID == providerID ||
		current.Revision >= relayProviderSelectionMaximumRevision {
		return RelayProviderSelection{}, ErrRelayProviderSelectionUnavailable
	}
	var instanceID string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM instances WHERE id='default'`).Scan(&instanceID); err != nil ||
		!validRelayProviderSelectionAuditTarget(instanceID) {
		return RelayProviderSelection{}, ErrRelayProviderSelectionUnavailable
	}
	now := s.now().UTC().Unix()
	if now <= 0 {
		return RelayProviderSelection{}, ErrRelayProviderSelectionUnavailable
	}
	next := RelayProviderSelection{ProviderID: providerID, Revision: current.Revision + 1}
	result, err := tx.ExecContext(ctx, `UPDATE relay_provider_selections
		SET provider_id=?, revision=?, updated_at=?, updated_by=?
		WHERE selection_key='active' AND provider_id=? AND revision=?`,
		next.ProviderID, next.Revision, now, relayProviderSelectionRepairActor,
		current.ProviderID, current.Revision)
	if err != nil {
		return RelayProviderSelection{}, err
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return RelayProviderSelection{}, ErrRelayProviderSelectionConflict
	}
	event := AuditEvent{
		ActorType: "system", ActorID: relayProviderSelectionRepairActor,
		Action: relayProviderSelectionRepairAction, TargetType: "instance", TargetID: instanceID,
		Outcome: "success", Metadata: map[string]any{
			"changed": true, "reason": "removed_active", "revision": next.Revision,
		},
	}
	if err := s.insertAudit(ctx, tx, event); err != nil {
		return RelayProviderSelection{}, err
	}
	if err := tx.Commit(); err != nil {
		return RelayProviderSelection{}, err
	}
	return next, nil
}

// EnsureRelayProviderSelection creates the initial selection once or verifies
// that the persisted selection still exists in the immutable deployment pool.
// A removed active ID fails closed instead of silently adopting the default.
func (s *Store) EnsureRelayProviderSelection(ctx context.Context, availableIDs []string, defaultID string) (RelayProviderSelection, error) {
	if s == nil || s.db == nil {
		return RelayProviderSelection{}, ErrRelayProviderSelectionUnavailable
	}
	available, err := validateRelayProviderSelectionInputs(availableIDs, defaultID)
	if err != nil {
		return RelayProviderSelection{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RelayProviderSelection{}, err
	}
	defer tx.Rollback()
	selection, updatedBy, err := readRelayProviderSelection(ctx, tx)
	if errors.Is(err, sql.ErrNoRows) {
		selection = RelayProviderSelection{ProviderID: defaultID, Revision: 1}
		now := s.now().UTC().Unix()
		if now <= 0 {
			return RelayProviderSelection{}, ErrRelayProviderSelectionUnavailable
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO relay_provider_selections(selection_key, provider_id, revision, updated_at, updated_by)
			VALUES('active', ?, 1, ?, 'system')`, defaultID, now); err != nil {
			return RelayProviderSelection{}, err
		}
	} else if err != nil {
		return RelayProviderSelection{}, err
	} else if _, exists := available[selection.ProviderID]; !exists || !validStoredRelayProviderSelection(selection, updatedBy) {
		return RelayProviderSelection{}, ErrRelayProviderSelectionUnavailable
	}
	if err := tx.Commit(); err != nil {
		return RelayProviderSelection{}, err
	}
	return selection, nil
}

// CompareAndSwapRelayProviderSelection commits one explicit selection. An
// idempotent request preserves revision/time; competing revisions fail.
func (s *Store) CompareAndSwapRelayProviderSelection(ctx context.Context, availableIDs []string, providerID string, expectedRevision int64, updatedBy string) (
	RelayProviderSelection, bool, error,
) {
	return s.compareAndSwapRelayProviderSelection(ctx, availableIDs, providerID, expectedRevision, updatedBy, nil)
}

// CompareAndSwapRelayProviderSelectionWithAudit commits the explicit
// selection and its privacy-preserving audit record in one transaction. The
// provider IDs are intentionally omitted from audit metadata.
func (s *Store) CompareAndSwapRelayProviderSelectionWithAudit(
	ctx context.Context,
	availableIDs []string,
	providerID string,
	expectedRevision int64,
	actorID, remoteIP, instanceID string,
) (RelayProviderSelection, bool, error) {
	if !validRelayProviderSelectionActor(actorID) || !validRelayProviderSelectionAuditTarget(instanceID) {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionUnavailable
	}
	audit := &AuditEvent{
		ActorType: "user", ActorID: actorID, Action: "provider.relay_selection",
		TargetType: "instance", TargetID: instanceID, Outcome: "success", RemoteIP: remoteIP,
	}
	return s.compareAndSwapRelayProviderSelection(ctx, availableIDs, providerID, expectedRevision, actorID, audit)
}

func (s *Store) compareAndSwapRelayProviderSelection(
	ctx context.Context,
	availableIDs []string,
	providerID string,
	expectedRevision int64,
	updatedBy string,
	audit *AuditEvent,
) (RelayProviderSelection, bool, error) {
	if s == nil || s.db == nil {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionUnavailable
	}
	available, err := validateRelayProviderSelectionInputs(availableIDs, providerID)
	if err != nil || expectedRevision < 1 || expectedRevision > relayProviderSelectionMaximumRevision ||
		!validRelayProviderSelectionActor(updatedBy) {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionUnavailable
	}
	if _, exists := available[providerID]; !exists {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RelayProviderSelection{}, false, err
	}
	defer tx.Rollback()
	current, currentUpdatedBy, err := readRelayProviderSelection(ctx, tx)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !validStoredRelayProviderSelection(current, currentUpdatedBy) {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionUnavailable
	}
	if err != nil {
		return RelayProviderSelection{}, false, err
	}
	if current.Revision != expectedRevision {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionConflict
	}
	if _, exists := available[current.ProviderID]; !exists {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionUnavailable
	}
	if current.ProviderID == providerID {
		if err := s.insertRelayProviderSelectionAudit(ctx, tx, audit, false, current.Revision); err != nil {
			return RelayProviderSelection{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return RelayProviderSelection{}, false, err
		}
		return current, false, nil
	}
	if current.Revision >= relayProviderSelectionMaximumRevision {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionUnavailable
	}
	now := s.now().UTC().Unix()
	if now <= 0 {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionUnavailable
	}
	next := RelayProviderSelection{ProviderID: providerID, Revision: current.Revision + 1}
	result, err := tx.ExecContext(ctx, `UPDATE relay_provider_selections
		SET provider_id=?, revision=?, updated_at=?, updated_by=? WHERE selection_key='active' AND revision=?`,
		next.ProviderID, next.Revision, now, updatedBy, current.Revision)
	if err != nil {
		return RelayProviderSelection{}, false, err
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return RelayProviderSelection{}, false, ErrRelayProviderSelectionConflict
	}
	if err := s.insertRelayProviderSelectionAudit(ctx, tx, audit, true, next.Revision); err != nil {
		return RelayProviderSelection{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return RelayProviderSelection{}, false, err
	}
	return next, true, nil
}

func (s *Store) insertRelayProviderSelectionAudit(ctx context.Context, tx *sql.Tx, audit *AuditEvent, changed bool, revision int64) error {
	if audit == nil {
		return nil
	}
	event := *audit
	event.Metadata = map[string]any{"changed": changed, "revision": revision}
	return s.insertAudit(ctx, tx, event)
}

func readRelayProviderSelection(ctx context.Context, tx *sql.Tx) (RelayProviderSelection, string, error) {
	var selection RelayProviderSelection
	var updatedAt int64
	var updatedBy string
	err := tx.QueryRowContext(ctx, `SELECT provider_id, revision, updated_at, updated_by
		FROM relay_provider_selections WHERE selection_key='active'`).Scan(
		&selection.ProviderID, &selection.Revision, &updatedAt, &updatedBy,
	)
	if err == nil && updatedAt <= 0 {
		return RelayProviderSelection{}, "", ErrRelayProviderSelectionUnavailable
	}
	return selection, updatedBy, err
}

func validateRelayProviderSelectionInputs(availableIDs []string, requiredID string) (map[string]struct{}, error) {
	if !providerbridge.ValidRelayProviderPoolID(requiredID) {
		return nil, ErrRelayProviderSelectionUnavailable
	}
	available, err := validateRelayProviderSelectionAvailableIDs(availableIDs)
	if err != nil {
		return nil, err
	}
	if _, exists := available[requiredID]; !exists {
		return nil, ErrRelayProviderSelectionUnavailable
	}
	return available, nil
}

func validateRelayProviderSelectionAvailableIDs(availableIDs []string) (map[string]struct{}, error) {
	if len(availableIDs) < 1 || len(availableIDs) > providerbridge.RelayProviderPoolMaximumEntries {
		return nil, ErrRelayProviderSelectionUnavailable
	}
	available := make(map[string]struct{}, len(availableIDs))
	previous := ""
	for _, providerID := range availableIDs {
		if !providerbridge.ValidRelayProviderPoolID(providerID) || providerID <= previous {
			return nil, ErrRelayProviderSelectionUnavailable
		}
		previous = providerID
		available[providerID] = struct{}{}
	}
	return available, nil
}

func validStoredRelayProviderSelection(selection RelayProviderSelection, updatedBy string) bool {
	return providerbridge.ValidRelayProviderPoolID(selection.ProviderID) && selection.Revision >= 1 &&
		selection.Revision <= relayProviderSelectionMaximumRevision && validRelayProviderSelectionActor(updatedBy)
}

func validRelayProviderSelectionActor(value string) bool {
	return value != "" && len(value) <= 128 && strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\x00\r\n\t")
}

func validRelayProviderSelectionAuditTarget(value string) bool {
	return value != "" && len(value) <= 128 && strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\x00\r\n\t")
}
