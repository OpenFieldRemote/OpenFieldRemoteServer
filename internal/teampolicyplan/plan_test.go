package teampolicyplan

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func testPolicies() []Policy {
	return []Policy{
		{DeviceID: "studio-mac", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control", "clipboard"}},
		{DeviceID: "build-windows", AllowedCapabilities: []string{}},
	}
}

func TestBuildVerifyIsCanonicalStableAndPrivacyBounded(t *testing.T) {
	body, built, err := Build("default", testPolicies())
	if err != nil {
		t.Fatal(err)
	}
	verified, err := Verify(body)
	if err != nil {
		t.Fatal(err)
	}
	if verified.TargetCount != 2 || verified.EnforcedCount != 1 || verified.RemovedCount != 1 ||
		verified.InstanceID != "default" || verified.InstanceDigest == "" || verified.PoliciesSHA256 == "" || verified.FileSHA256 != built.FileSHA256 {
		t.Fatalf("verification=%+v", verified)
	}
	if len(verified.Policies) != 2 || verified.Policies[0].DeviceID != "build-windows" || verified.Policies[0].AllowedCapabilities == nil {
		t.Fatalf("verification did not preserve canonical empty capability array: %+v", verified.Policies)
	}
	reversed := testPolicies()
	reversed[0], reversed[1] = reversed[1], reversed[0]
	again, _, err := Build("default", reversed)
	if err != nil || !bytes.Equal(body, again) {
		t.Fatalf("stable build err=%v\nfirst=%s\nsecond=%s", err, body, again)
	}
	for _, forbidden := range []string{"updatedAt", "updatedBy", "expectedRevision", "viewer", "signature", "sessionId", "ipAddress"} {
		if bytes.Contains(body, []byte(forbidden)) {
			t.Fatalf("plan contains forbidden field %q: %s", forbidden, body)
		}
	}
	if err := VerifyFileDigest(body, FileDigest(body)); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejectsAmbiguousNonCanonicalAndTamperedPlans(t *testing.T) {
	body, _, err := Build("default", testPolicies())
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatal(err)
	}
	unknown := append(append([]byte(nil), body[:len(body)-1]...), []byte(`,"secret":"x"}`)...)
	duplicate := bytes.Replace(body, []byte(`"format":"`), []byte(`"format":"x","format":"`), 1)
	pretty, _ := json.MarshalIndent(document, "", "  ")
	tampered := bytes.Replace(body, []byte(`"maxSessionDuration":"1h"`), []byte(`"maxSessionDuration":"30m"`), 1)
	trailing := append(append([]byte(nil), body...), []byte(` {}`)...)
	for name, candidate := range map[string][]byte{
		"unknown": unknown, "duplicate": duplicate, "pretty": pretty, "tampered": tampered, "trailing": trailing,
	} {
		if _, err := Verify(candidate); err == nil {
			t.Errorf("%s plan was accepted: %s", name, candidate)
		}
	}
	if err := VerifyFileDigest(body, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong complete-file digest was accepted")
	}
	if err := VerifyFileDigest(body, strings.ToUpper(FileDigest(body))); err == nil {
		t.Fatal("uppercase complete-file digest was accepted")
	}
	if err := VerifyFileDigest(body, " "+FileDigest(body)); err == nil {
		t.Fatal("whitespace-padded complete-file digest was accepted")
	}
}

func TestBuildRejectsInvalidPolicySemantics(t *testing.T) {
	invalid := []Policy{testPolicies()[0]}
	cases := map[string]func(*Policy){
		"empty capabilities":   func(policy *Policy) { policy.AllowedCapabilities = []string{} },
		"duplicate capability": func(policy *Policy) { policy.AllowedCapabilities = []string{"screen", "screen"} },
		"wrong order":          func(policy *Policy) { policy.AllowedCapabilities = []string{"control", "screen"} },
		"bad duration":         func(policy *Policy) { policy.MaxSessionDuration = "8h" },
		"bad trust":            func(policy *Policy) { policy.MaxTrustLease = "forever" },
		"bidi device":          func(policy *Policy) { policy.DeviceID = "safe\u202eevil" },
	}
	for name, mutate := range cases {
		candidate := invalid[0]
		candidate.AllowedCapabilities = append([]string(nil), invalid[0].AllowedCapabilities...)
		mutate(&candidate)
		if _, _, err := Build("default", []Policy{candidate}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	removed := Policy{DeviceID: "removed", Enforced: false, MaxTrustLease: "7d", AllowedCapabilities: []string{}}
	if _, _, err := Build("default", []Policy{removed}); err == nil {
		t.Fatal("removed policy with a ceiling was accepted")
	}
	tooMany := make([]Policy, MaxPolicies+1)
	for index := range tooMany {
		tooMany[index] = Policy{DeviceID: strings.Repeat("a", 100) + strings.Repeat("0", 20) + string(rune('A'+index%26)), AllowedCapabilities: []string{}}
	}
	if _, _, err := Build("default", tooMany); err == nil {
		t.Fatal("oversized policy collection was accepted")
	}
}
