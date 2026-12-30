package accountretention

import (
	"bytes"
	"testing"
	"time"
)

func TestDisclosureBuildVerifyAndContract(t *testing.T) {
	now := time.Date(2026, 7, 30, 21, 0, 0, 123000000, time.UTC)
	policy := Policy{RecoveryWorkflowRetentionDays: 90}
	attempt := now.Add(-time.Minute)
	status := InitialEnforcementStatus(policy)
	status.State, status.LastAttemptAt, status.LastSuccessAt = "ready", &attempt, &attempt
	status.LastDeletedApprovals, status.LastDeletedResets = 3, 2
	encoded, created, err := Build(now, "0.4.223-alpha", policy, status)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := Verify(encoded)
	if err != nil || verified != created {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	if verified.EntryCount != 9 || verified.ErasureReady || !verified.RecoveryWorkflowEnforced || verified.EnforcementState != "ready" || verified.PolicyID != PolicyID(policy) || verified.FileSHA256 == "" {
		t.Fatalf("verification=%+v", verified)
	}
	entries := Entries(policy)
	if entries[0].MaximumSeconds != 12*60*60 || entries[3].MaximumSeconds != 90*24*60*60 || entries[3].CurrentEnforcement != "scheduled-delete-enforced" || entries[4].CurrentEnforcement != "append-only-enforced" || entries[7].Authority != "deployment" {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestPolicyParsingAndDisabledDisclosure(t *testing.T) {
	for _, valid := range []string{"", "30", "90", "3650"} {
		if _, err := ParsePolicy(valid); err != nil {
			t.Fatalf("valid policy %q: %v", valid, err)
		}
	}
	for _, invalid := range []string{" ", "0", "029", "29", "3651", "90d", "+90", " 90 "} {
		if _, err := ParsePolicy(invalid); err == nil {
			t.Fatalf("invalid policy %q passed", invalid)
		}
	}
	policy := Policy{}
	encoded, verified, err := Build(time.Date(2026, 7, 30, 21, 0, 0, 0, time.UTC), "0.4.223-alpha", policy, InitialEnforcementStatus(policy))
	if err != nil || verified.RecoveryWorkflowEnforced || verified.EnforcementState != "disabled" || Entries(policy)[3] != baseEntries[3] {
		t.Fatalf("verified=%+v err=%v encoded=%s", verified, err, encoded)
	}
}

func TestDisclosureRejectsAmbiguityMutationAndTrailingData(t *testing.T) {
	policy := Policy{RecoveryWorkflowRetentionDays: 90}
	status := InitialEnforcementStatus(policy)
	encoded, _, err := Build(time.Date(2026, 7, 30, 21, 0, 0, 0, time.UTC), "0.4.223-alpha", policy, status)
	if err != nil {
		t.Fatal(err)
	}
	for name, candidate := range map[string][]byte{
		"unknown":   bytes.Replace(encoded, []byte(`"profile":`), []byte(`"unknown":true,"profile":`), 1),
		"duplicate": bytes.Replace(encoded, []byte(`"format":`), []byte(`"format":"openfield-account-retention-disclosure","format":`), 1),
		"policy":    bytes.Replace(encoded, []byte(`"runtime-enforced"`), []byte(`"no-automatic-expiry"`), 1),
		"days":      bytes.Replace(encoded, []byte(`"maximumSeconds":7776000`), []byte(`"maximumSeconds":7862400`), 1),
		"status":    bytes.Replace(encoded, []byte(`"state":"waiting"`), []byte(`"state":"ready"`), 1),
		"trailing":  append(append([]byte(nil), encoded...), []byte("\n{}")...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(candidate); err == nil {
				t.Fatal("mutated disclosure passed")
			}
		})
	}
}
