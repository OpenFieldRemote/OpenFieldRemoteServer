package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxOpenTeamHostPolicyPlanApprovals           = 32
	MaxAppliedTeamHostPolicyPlanApprovalReceipts = 32
)

var (
	ErrTeamHostPolicyPlanApproval        = errors.New("team Host policy plan approval is invalid")
	ErrTeamHostPolicyPlanApprovalState   = errors.New("team Host policy plan approval state does not permit this operation")
	ErrTeamHostPolicyPlanApprovalSelf    = errors.New("team Host policy plan approval requires a different user")
	ErrTeamHostPolicyPlanApprovalExpired = errors.New("team Host policy plan approval expired")
	ErrTeamHostPolicyPlanApprovalLimit   = errors.New("too many open team Host policy plan approvals")
)

// TeamHostPolicyPlanApproval is a durable, privacy-bounded two-person
// authorization record. The Server never stores the plan body or device IDs in
// this table: exact file and canonical revision digests bind the bytes reviewed
// by two distinct accounts to the later atomic apply transaction.
type TeamHostPolicyPlanApproval struct {
	ID                 string     `json:"id"`
	FileSHA256         string     `json:"fileSha256"`
	PoliciesSHA256     string     `json:"policiesSha256"`
	RevisionsSHA256    string     `json:"revisionsSha256"`
	TargetCount        int        `json:"targetCount"`
	Status             string     `json:"status"`
	PreparedBy         string     `json:"preparedBy"`
	PreparedAt         time.Time  `json:"preparedAt"`
	ExpiresAt          time.Time  `json:"expiresAt"`
	ApprovedBy         string     `json:"approvedBy,omitempty"`
	ApprovedAt         *time.Time `json:"approvedAt,omitempty"`
	AppliedBy          string     `json:"appliedBy,omitempty"`
	AppliedAt          *time.Time `json:"appliedAt,omitempty"`
	CancelledBy        string     `json:"cancelledBy,omitempty"`
	CancelledAt        *time.Time `json:"cancelledAt,omitempty"`
	SignatureSHA256    string     `json:"signatureSha256,omitempty"`
	SigningKeyID       string     `json:"signingKeyId,omitempty"`
	SignatureExpiresAt *time.Time `json:"signatureExpiresAt,omitempty"`
}

// TeamHostPolicyPlanSignatureBinding is the minimum durable evidence needed
// to bind a two-account approval to one separately verified signature file.
// The Store never persists signature bytes or trust keys.
type TeamHostPolicyPlanSignatureBinding struct {
	SignatureSHA256 string
	SigningKeyID    string
	ExpiresAt       time.Time
}

// TeamHostPolicyPlanRevisionDigest returns the domain-separated digest used to
// bind an ordered preview revision set without persisting device IDs.
func TeamHostPolicyPlanRevisionDigest(targets []DeviceTrustPolicyPlanTarget) (string, error) {
	_, _, _, digest, err := teamHostPolicyPlanApprovalInputs(targets)
	return digest, err
}

// PrepareTeamHostPolicyPlanApproval records the exact plan/revision binding
// only after every current revision is checked in the same transaction. It
// returns the projected policies so the caller can retain the reviewed diff.
func (s *Store) PrepareTeamHostPolicyPlanApproval(ctx context.Context, fileSHA256, policiesSHA256 string, targets []DeviceTrustPolicyPlanTarget, actorID string, ttl time.Duration, signatureBindings ...TeamHostPolicyPlanSignatureBinding) (TeamHostPolicyPlanApproval, []DeviceTrustPolicyBatchResult, error) {
	entries, expected, _, revisionsSHA256, err := teamHostPolicyPlanApprovalInputs(targets)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	computedPoliciesSHA256, digestErr := teamHostPolicyPlanPoliciesDigest(entries)
	if digestErr != nil {
		return TeamHostPolicyPlanApproval{}, nil, fmt.Errorf("%w: encode policy digest", ErrTeamHostPolicyPlanApproval)
	}
	if !constantTimeApprovalString(policiesSHA256, computedPoliciesSHA256) {
		return TeamHostPolicyPlanApproval{}, nil, fmt.Errorf("%w: policy digest mismatch", ErrTeamHostPolicyPlanApproval)
	}
	if !validApprovalActor(actorID) || !validApprovalDigest(fileSHA256) || !validApprovalDigest(policiesSHA256) || ttl < time.Minute || ttl > time.Hour {
		return TeamHostPolicyPlanApproval{}, nil, fmt.Errorf("%w: metadata", ErrTeamHostPolicyPlanApproval)
	}
	id, err := randomID("policy-approval")
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	now := s.now().UTC()
	expiresAt := now.Add(ttl)
	signature, err := normalizeTeamHostPolicyPlanSignatureBinding(signatureBindings, now, expiresAt)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	defer tx.Rollback()
	if err := expireTeamHostPolicyPlanApprovals(ctx, tx, now); err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	var open int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_host_policy_plan_approvals WHERE status IN ('pending', 'approved') AND expires_at > ?`, now.Unix()).Scan(&open); err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	if open >= MaxOpenTeamHostPolicyPlanApprovals {
		return TeamHostPolicyPlanApproval{}, nil, ErrTeamHostPolicyPlanApprovalLimit
	}
	results, err := deviceTrustPolicyPlanInTx(ctx, tx, entries, expected, "", false, now)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO team_host_policy_plan_approvals(
		id, file_sha256, policies_sha256, revisions_sha256, target_count, status, prepared_by, prepared_at, expires_at,
		signature_sha256, signing_key_id, signature_expires_at)
		VALUES(?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)`, id, fileSHA256, policiesSHA256, revisionsSHA256, len(targets), actorID, now.Unix(), expiresAt.Unix(),
		nullableApprovalString(signature.SignatureSHA256), nullableApprovalString(signature.SigningKeyID), nullableApprovalUnix(signature.ExpiresAt)); err != nil {
		return TeamHostPolicyPlanApproval{}, nil, fmt.Errorf("prepare team Host policy plan approval: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	return TeamHostPolicyPlanApproval{
		ID: id, FileSHA256: fileSHA256, PoliciesSHA256: policiesSHA256, RevisionsSHA256: revisionsSHA256,
		TargetCount: len(targets), Status: "pending", PreparedBy: actorID, PreparedAt: now, ExpiresAt: expiresAt,
		SignatureSHA256: signature.SignatureSHA256, SigningKeyID: signature.SigningKeyID, SignatureExpiresAt: nullableApprovalTimeValue(signature.ExpiresAt),
	}, results, nil
}

// ApproveTeamHostPolicyPlanApproval requires a different account and rechecks
// every bound device revision before moving pending -> approved.
func (s *Store) ApproveTeamHostPolicyPlanApproval(ctx context.Context, approvalID, fileSHA256, policiesSHA256 string, targets []DeviceTrustPolicyPlanTarget, actorID string, signatureBindings ...TeamHostPolicyPlanSignatureBinding) (TeamHostPolicyPlanApproval, error) {
	entries, expected, _, revisionsSHA256, err := teamHostPolicyPlanApprovalInputs(targets)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	computedPoliciesSHA256, digestErr := teamHostPolicyPlanPoliciesDigest(entries)
	if digestErr != nil {
		return TeamHostPolicyPlanApproval{}, fmt.Errorf("%w: encode policy digest", ErrTeamHostPolicyPlanApproval)
	}
	if !constantTimeApprovalString(policiesSHA256, computedPoliciesSHA256) {
		return TeamHostPolicyPlanApproval{}, fmt.Errorf("%w: policy digest mismatch", ErrTeamHostPolicyPlanApproval)
	}
	if !validApprovalID(approvalID) || !validApprovalActor(actorID) || !validApprovalDigest(fileSHA256) || !validApprovalDigest(policiesSHA256) {
		return TeamHostPolicyPlanApproval{}, fmt.Errorf("%w: metadata", ErrTeamHostPolicyPlanApproval)
	}
	now := s.now().UTC()
	signature, err := normalizeTeamHostPolicyPlanSignatureBinding(signatureBindings, now, now)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	defer tx.Rollback()
	if err := expireTeamHostPolicyPlanApprovals(ctx, tx, now); err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	approval, err := teamHostPolicyPlanApprovalInTx(ctx, tx, approvalID)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	if approval.Status == "expired" {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApprovalExpired
	}
	if approval.Status != "pending" {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApprovalState
	}
	if approval.PreparedBy == actorID {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApprovalSelf
	}
	if !approvalBindingMatches(approval, fileSHA256, policiesSHA256, revisionsSHA256, len(targets), signature) {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApproval
	}
	if _, err := deviceTrustPolicyPlanInTx(ctx, tx, entries, expected, "", false, now); err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='approved', approved_by=?, approved_at=? WHERE id=? AND status='pending'`, actorID, now.Unix(), approvalID)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApprovalState
	}
	approval.Status, approval.ApprovedBy, approval.ApprovedAt = "approved", actorID, &now
	if err := tx.Commit(); err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	return approval, nil
}

// ApplyApprovedTeamHostPolicyPlan consumes an approved record and mutates all
// desired policies in one transaction. A stale revision, mismatched byte
// digest, or approval-state race rolls back both policy writes and consumption.
func (s *Store) ApplyApprovedTeamHostPolicyPlan(ctx context.Context, approvalID, fileSHA256, policiesSHA256 string, targets []DeviceTrustPolicyPlanTarget, actorID string, signatureBindings ...TeamHostPolicyPlanSignatureBinding) (TeamHostPolicyPlanApproval, []DeviceTrustPolicyBatchResult, error) {
	entries, expected, _, revisionsSHA256, err := teamHostPolicyPlanApprovalInputs(targets)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	computedPoliciesSHA256, digestErr := teamHostPolicyPlanPoliciesDigest(entries)
	if digestErr != nil {
		return TeamHostPolicyPlanApproval{}, nil, fmt.Errorf("%w: encode policy digest", ErrTeamHostPolicyPlanApproval)
	}
	if !constantTimeApprovalString(policiesSHA256, computedPoliciesSHA256) {
		return TeamHostPolicyPlanApproval{}, nil, fmt.Errorf("%w: policy digest mismatch", ErrTeamHostPolicyPlanApproval)
	}
	if !validApprovalID(approvalID) || !validApprovalActor(actorID) || !validApprovalDigest(fileSHA256) || !validApprovalDigest(policiesSHA256) {
		return TeamHostPolicyPlanApproval{}, nil, fmt.Errorf("%w: metadata", ErrTeamHostPolicyPlanApproval)
	}
	now := s.now().UTC()
	signature, err := normalizeTeamHostPolicyPlanSignatureBinding(signatureBindings, now, now)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	defer tx.Rollback()
	if err := expireTeamHostPolicyPlanApprovals(ctx, tx, now); err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	approval, err := teamHostPolicyPlanApprovalInTx(ctx, tx, approvalID)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	if approval.Status == "expired" {
		return TeamHostPolicyPlanApproval{}, nil, ErrTeamHostPolicyPlanApprovalExpired
	}
	if approval.Status != "approved" {
		return TeamHostPolicyPlanApproval{}, nil, ErrTeamHostPolicyPlanApprovalState
	}
	if !approvalBindingMatches(approval, fileSHA256, policiesSHA256, revisionsSHA256, len(targets), signature) {
		return TeamHostPolicyPlanApproval{}, nil, ErrTeamHostPolicyPlanApproval
	}
	var scheduledRollouts int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_host_policy_rollouts WHERE approval_id=? AND status='scheduled'`, approvalID).Scan(&scheduledRollouts); err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	if scheduledRollouts != 0 {
		return TeamHostPolicyPlanApproval{}, nil, ErrTeamHostPolicyPlanApprovalState
	}
	results, err := deviceTrustPolicyPlanInTx(ctx, tx, entries, expected, actorID, true, now)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='applied', applied_by=?, applied_at=? WHERE id=? AND status='approved'`, actorID, now.Unix(), approvalID)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return TeamHostPolicyPlanApproval{}, nil, ErrTeamHostPolicyPlanApprovalState
	}
	if _, err := tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='superseded'
		WHERE id != ? AND file_sha256=? AND revisions_sha256=? AND status IN ('pending', 'approved')`, approvalID, fileSHA256, revisionsSHA256); err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	approval.Status, approval.AppliedBy, approval.AppliedAt = "applied", actorID, &now
	if err := tx.Commit(); err != nil {
		return TeamHostPolicyPlanApproval{}, nil, err
	}
	return approval, results, nil
}

// CancelTeamHostPolicyPlanApproval lets any currently authorized owner/admin
// close an outstanding approval. Authorization and recent authentication are
// enforced by the Server before this durable state transition.
func (s *Store) CancelTeamHostPolicyPlanApproval(ctx context.Context, approvalID, actorID string) (TeamHostPolicyPlanApproval, error) {
	if !validApprovalID(approvalID) || !validApprovalActor(actorID) {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApproval
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	defer tx.Rollback()
	if err := expireTeamHostPolicyPlanApprovals(ctx, tx, now); err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	approval, err := teamHostPolicyPlanApprovalInTx(ctx, tx, approvalID)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	if approval.Status == "expired" {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApprovalExpired
	}
	if approval.Status != "pending" && approval.Status != "approved" {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApprovalState
	}
	result, err := tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='cancelled', cancelled_by=?, cancelled_at=? WHERE id=? AND status IN ('pending', 'approved')`, actorID, now.Unix(), approvalID)
	if err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApprovalState
	}
	if _, err := tx.ExecContext(ctx, `UPDATE team_host_policy_rollouts SET status='cancelled', completed_at=?
		WHERE approval_id=? AND status='scheduled'`, now.Unix(), approvalID); err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	approval.Status, approval.CancelledBy, approval.CancelledAt = "cancelled", actorID, &now
	if err := tx.Commit(); err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	return approval, nil
}

// ListOpenTeamHostPolicyPlanApprovals exposes only privacy-bounded active
// approval summaries. Device IDs and desired policy contents remain in the
// reviewers' exact local file, not in this listing.
func (s *Store) ListOpenTeamHostPolicyPlanApprovals(ctx context.Context) ([]TeamHostPolicyPlanApproval, error) {
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := expireTeamHostPolicyPlanApprovals(ctx, tx, now); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, file_sha256, policies_sha256, revisions_sha256, target_count, status,
		prepared_by, prepared_at, expires_at, approved_by, approved_at, applied_by, applied_at, cancelled_by, cancelled_at,
		signature_sha256, signing_key_id, signature_expires_at
		FROM team_host_policy_plan_approvals WHERE status IN ('pending', 'approved') ORDER BY prepared_at DESC, id LIMIT ?`, MaxOpenTeamHostPolicyPlanApprovals)
	if err != nil {
		return nil, err
	}
	items := make([]TeamHostPolicyPlanApproval, 0)
	for rows.Next() {
		item, err := scanTeamHostPolicyPlanApproval(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return items, nil
}

// GetTeamHostPolicyPlanApproval loads one exact durable authorization record.
// Callers must enforce authorization and must not treat a non-applied record as
// receipt evidence.
func (s *Store) GetTeamHostPolicyPlanApproval(ctx context.Context, approvalID string) (TeamHostPolicyPlanApproval, error) {
	if !validApprovalID(approvalID) {
		return TeamHostPolicyPlanApproval{}, ErrTeamHostPolicyPlanApproval
	}
	row := s.db.QueryRowContext(ctx, `SELECT id, file_sha256, policies_sha256, revisions_sha256, target_count, status,
		prepared_by, prepared_at, expires_at, approved_by, approved_at, applied_by, applied_at, cancelled_by, cancelled_at,
		signature_sha256, signing_key_id, signature_expires_at
		FROM team_host_policy_plan_approvals WHERE id=?`, approvalID)
	item, err := scanTeamHostPolicyPlanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamHostPolicyPlanApproval{}, ErrNotFound
	}
	return item, err
}

// ListAppliedTeamHostPolicyPlanApprovals returns the newest immutable records
// eligible for portable receipt export. The bound plan body and device IDs are
// not stored in or reconstructed from these records.
func (s *Store) ListAppliedTeamHostPolicyPlanApprovals(ctx context.Context) ([]TeamHostPolicyPlanApproval, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, file_sha256, policies_sha256, revisions_sha256, target_count, status,
		prepared_by, prepared_at, expires_at, approved_by, approved_at, applied_by, applied_at, cancelled_by, cancelled_at,
		signature_sha256, signing_key_id, signature_expires_at
		FROM team_host_policy_plan_approvals WHERE status='applied' ORDER BY applied_at DESC, id LIMIT ?`, MaxAppliedTeamHostPolicyPlanApprovalReceipts)
	if err != nil {
		return nil, err
	}
	items := make([]TeamHostPolicyPlanApproval, 0)
	for rows.Next() {
		item, err := scanTeamHostPolicyPlanApproval(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return items, nil
}

func teamHostPolicyPlanApprovalInputs(targets []DeviceTrustPolicyPlanTarget) ([]DeviceTrustPolicyPlanEntry, map[string]int64, []byte, string, error) {
	if len(targets) == 0 || len(targets) > MaxDeviceTrustPolicyPlanEntries {
		return nil, nil, nil, "", ErrTeamHostPolicyPlanApproval
	}
	entries := make([]DeviceTrustPolicyPlanEntry, 0, len(targets))
	expected := make(map[string]int64, len(targets))
	revisions := make([]DeviceTrustPolicyBatchTarget, 0, len(targets))
	for _, target := range targets {
		if target.ExpectedRevision < 1 {
			return nil, nil, nil, "", ErrTeamHostPolicyPlanApproval
		}
		entries = append(entries, target.Policy)
		expected[target.Policy.DeviceID] = target.ExpectedRevision
		revisions = append(revisions, DeviceTrustPolicyBatchTarget{DeviceID: target.Policy.DeviceID, ExpectedRevision: target.ExpectedRevision})
	}
	if err := validateDeviceTrustPolicyPlanEntries(entries); err != nil || len(expected) != len(targets) {
		return nil, nil, nil, "", ErrTeamHostPolicyPlanApproval
	}
	revisionsJSON, err := json.Marshal(revisions)
	if err != nil {
		return nil, nil, nil, "", err
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte("openfield-team-host-policy-plan-revisions-v1\x00"))
	_, _ = digest.Write(revisionsJSON)
	return entries, expected, revisionsJSON, hex.EncodeToString(digest.Sum(nil)), nil
}

func teamHostPolicyPlanPoliciesDigest(entries []DeviceTrustPolicyPlanEntry) (string, error) {
	type canonicalPolicy struct {
		DeviceID            string   `json:"deviceId"`
		Enforced            bool     `json:"enforced"`
		MaxTrustLease       string   `json:"maxTrustLease"`
		MaxSessionDuration  string   `json:"maxSessionDuration"`
		AllowedCapabilities []string `json:"allowedCapabilities"`
	}
	policies := make([]canonicalPolicy, 0, len(entries))
	for _, entry := range entries {
		policies = append(policies, canonicalPolicy{
			DeviceID: entry.DeviceID, Enforced: entry.Enforced, MaxTrustLease: entry.MaxTrustLease,
			MaxSessionDuration: entry.MaxSessionDuration, AllowedCapabilities: entry.AllowedCapabilities,
		})
	}
	encoded, err := json.Marshal(policies)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func expireTeamHostPolicyPlanApprovals(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE team_host_policy_rollouts SET status='expired', completed_at=?
		WHERE status='scheduled' AND approval_id IN (
			SELECT id FROM team_host_policy_plan_approvals WHERE status IN ('pending', 'approved') AND expires_at <= ?
		)`, now.Unix(), now.Unix()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='expired'
		WHERE status IN ('pending', 'approved') AND expires_at <= ?`, now.Unix())
	return err
}

func teamHostPolicyPlanApprovalInTx(ctx context.Context, tx *sql.Tx, approvalID string) (TeamHostPolicyPlanApproval, error) {
	row := tx.QueryRowContext(ctx, `SELECT id, file_sha256, policies_sha256, revisions_sha256, target_count, status,
		prepared_by, prepared_at, expires_at, approved_by, approved_at, applied_by, applied_at, cancelled_by, cancelled_at,
		signature_sha256, signing_key_id, signature_expires_at
		FROM team_host_policy_plan_approvals WHERE id=?`, approvalID)
	item, err := scanTeamHostPolicyPlanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamHostPolicyPlanApproval{}, ErrNotFound
	}
	return item, err
}

type approvalScanner interface{ Scan(...any) error }

func scanTeamHostPolicyPlanApproval(scanner approvalScanner) (TeamHostPolicyPlanApproval, error) {
	var item TeamHostPolicyPlanApproval
	var preparedAt, expiresAt int64
	var approvedBy, appliedBy, cancelledBy sql.NullString
	var signatureSHA256, signingKeyID sql.NullString
	var approvedAt, appliedAt, cancelledAt, signatureExpiresAt sql.NullInt64
	if err := scanner.Scan(&item.ID, &item.FileSHA256, &item.PoliciesSHA256, &item.RevisionsSHA256, &item.TargetCount, &item.Status,
		&item.PreparedBy, &preparedAt, &expiresAt, &approvedBy, &approvedAt, &appliedBy, &appliedAt, &cancelledBy, &cancelledAt,
		&signatureSHA256, &signingKeyID, &signatureExpiresAt); err != nil {
		return TeamHostPolicyPlanApproval{}, err
	}
	item.PreparedAt, item.ExpiresAt = time.Unix(preparedAt, 0).UTC(), time.Unix(expiresAt, 0).UTC()
	item.ApprovedBy, item.AppliedBy, item.CancelledBy = approvedBy.String, appliedBy.String, cancelledBy.String
	item.ApprovedAt = nullableApprovalTime(approvedAt)
	item.AppliedAt = nullableApprovalTime(appliedAt)
	item.CancelledAt = nullableApprovalTime(cancelledAt)
	item.SignatureSHA256, item.SigningKeyID = signatureSHA256.String, signingKeyID.String
	item.SignatureExpiresAt = nullableApprovalTime(signatureExpiresAt)
	return item, nil
}

func nullableApprovalTime(value sql.NullInt64) *time.Time {
	if !value.Valid {
		return nil
	}
	result := time.Unix(value.Int64, 0).UTC()
	return &result
}

func nullableApprovalTimeValue(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	result := value.UTC()
	return &result
}

func nullableApprovalString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func nullableApprovalUnix(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC().Unix()
}

func normalizeTeamHostPolicyPlanSignatureBinding(values []TeamHostPolicyPlanSignatureBinding, now, minimumExpiry time.Time) (TeamHostPolicyPlanSignatureBinding, error) {
	if len(values) > 1 {
		return TeamHostPolicyPlanSignatureBinding{}, ErrTeamHostPolicyPlanApproval
	}
	if len(values) == 0 {
		return TeamHostPolicyPlanSignatureBinding{}, nil
	}
	binding := values[0]
	binding.ExpiresAt = binding.ExpiresAt.UTC()
	if !validApprovalDigest(binding.SignatureSHA256) || !validApprovalSignatureKeyID(binding.SigningKeyID) ||
		binding.ExpiresAt.IsZero() || binding.ExpiresAt.Nanosecond() != 0 || !binding.ExpiresAt.After(now.UTC()) || binding.ExpiresAt.Before(minimumExpiry.UTC()) {
		return TeamHostPolicyPlanSignatureBinding{}, ErrTeamHostPolicyPlanApproval
	}
	return binding, nil
}

func validApprovalSignatureKeyID(value string) bool {
	if !strings.HasPrefix(value, "ed25519-") || strings.TrimSpace(value) != value {
		return false
	}
	encoded := strings.TrimPrefix(value, "ed25519-")
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == encoded
}

func equalApprovalTime(persisted *time.Time, supplied time.Time) bool {
	if persisted == nil {
		return supplied.IsZero()
	}
	return !supplied.IsZero() && persisted.Equal(supplied)
}

func approvalBindingMatches(approval TeamHostPolicyPlanApproval, fileSHA256, policiesSHA256, revisionsSHA256 string, targetCount int, signature TeamHostPolicyPlanSignatureBinding) bool {
	return constantTimeApprovalString(approval.FileSHA256, fileSHA256) && constantTimeApprovalString(approval.PoliciesSHA256, policiesSHA256) &&
		constantTimeApprovalString(approval.RevisionsSHA256, revisionsSHA256) && approval.TargetCount == targetCount &&
		constantTimeApprovalString(approval.SignatureSHA256, signature.SignatureSHA256) &&
		constantTimeApprovalString(approval.SigningKeyID, signature.SigningKeyID) && equalApprovalTime(approval.SignatureExpiresAt, signature.ExpiresAt)
}

func constantTimeApprovalString(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func validApprovalDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) || value != strings.TrimSpace(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func validApprovalActor(value string) bool {
	if value == "" || strings.TrimSpace(value) != value || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 128 {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validApprovalID(value string) bool {
	return strings.HasPrefix(value, "policy-approval-") && len(value) == len("policy-approval-")+16 && validApprovalActor(value)
}
