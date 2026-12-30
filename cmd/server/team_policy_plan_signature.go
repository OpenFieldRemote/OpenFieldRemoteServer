package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
)

var (
	errTeamHostPolicyPlanSignatureRequired   = errors.New("team Host policy plan signature is required")
	errTeamHostPolicyPlanSignatureUnexpected = errors.New("team Host policy plan signatures are not configured")
)

// teamHostPolicyPlanSignaturePolicy contains only public trust anchors. The
// offline private signer is intentionally never loaded into the Server.
type teamHostPolicyPlanSignaturePolicy struct {
	trusted []teampolicyplan.SignatureTrustKey
	now     func() time.Time
}

type teamHostPolicyPlanSignaturePublicConfig struct {
	Required                    bool     `json:"required"`
	Algorithm                   string   `json:"algorithm"`
	TrustedKeyIDs               []string `json:"trustedKeyIds"`
	MaxSignatureLifetimeSeconds int64    `json:"maxSignatureLifetimeSeconds"`
}

func loadTeamHostPolicyPlanSignaturePolicy(pathList string) (teamHostPolicyPlanSignaturePolicy, error) {
	if pathList == "" {
		return teamHostPolicyPlanSignaturePolicy{}, nil
	}
	paths := filepath.SplitList(pathList)
	if len(paths) == 0 || len(paths) > teampolicyplan.MaxSignatureTrustKeys {
		return teamHostPolicyPlanSignaturePolicy{}, fmt.Errorf("OPENFIELD_TEAM_HOST_POLICY_PLAN_TRUST_KEY_FILES requires 1 to %d paths", teampolicyplan.MaxSignatureTrustKeys)
	}
	policy := teamHostPolicyPlanSignaturePolicy{trusted: make([]teampolicyplan.SignatureTrustKey, 0, len(paths))}
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if path == "" {
			return teamHostPolicyPlanSignaturePolicy{}, errors.New("OPENFIELD_TEAM_HOST_POLICY_PLAN_TRUST_KEY_FILES contains an empty path")
		}
		key, err := teampolicyplan.ReadSignatureTrustKey(path)
		if err != nil {
			return teamHostPolicyPlanSignaturePolicy{}, err
		}
		if _, duplicate := seen[key.KeyID]; duplicate {
			return teamHostPolicyPlanSignaturePolicy{}, errors.New("OPENFIELD_TEAM_HOST_POLICY_PLAN_TRUST_KEY_FILES repeats a key ID")
		}
		seen[key.KeyID] = struct{}{}
		policy.trusted = append(policy.trusted, key)
	}
	return policy, nil
}

func (policy teamHostPolicyPlanSignaturePolicy) Enabled() bool {
	return len(policy.trusted) > 0
}

func (policy teamHostPolicyPlanSignaturePolicy) currentTime() time.Time {
	if policy.now != nil {
		return policy.now().UTC()
	}
	return time.Now().UTC()
}

func (policy teamHostPolicyPlanSignaturePolicy) publicConfig() teamHostPolicyPlanSignaturePublicConfig {
	keyIDs := make([]string, 0, len(policy.trusted))
	for _, key := range policy.trusted {
		keyIDs = append(keyIDs, key.KeyID)
	}
	sort.Strings(keyIDs)
	algorithm := ""
	if policy.Enabled() {
		algorithm = teampolicyplan.SignatureAlgorithm
	}
	return teamHostPolicyPlanSignaturePublicConfig{
		Required: policy.Enabled(), Algorithm: algorithm, TrustedKeyIDs: keyIDs,
		MaxSignatureLifetimeSeconds: int64(teampolicyplan.MaxSignatureTTL / time.Second),
	}
}

func (policy teamHostPolicyPlanSignaturePolicy) verify(plan []byte, encodedSignature string) (*teampolicyplan.SignatureAuthentication, error) {
	if !policy.Enabled() {
		if encodedSignature != "" {
			return nil, errTeamHostPolicyPlanSignatureUnexpected
		}
		return nil, nil
	}
	if encodedSignature == "" {
		return nil, errTeamHostPolicyPlanSignatureRequired
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(encodedSignature)
	if err != nil || base64.RawURLEncoding.EncodeToString(signature) != encodedSignature || len(signature) == 0 || int64(len(signature)) > teampolicyplan.MaxSignatureBytes {
		return nil, teampolicyplan.ErrInvalidSignature
	}
	authentication, err := teampolicyplan.VerifySignature(plan, signature, policy.trusted, policy.currentTime())
	if err != nil {
		return nil, err
	}
	return &authentication, nil
}

func teamHostPolicyPlanSignatureBindings(authentication *teampolicyplan.SignatureAuthentication) []store.TeamHostPolicyPlanSignatureBinding {
	if authentication == nil {
		return nil
	}
	return []store.TeamHostPolicyPlanSignatureBinding{{
		SignatureSHA256: authentication.SignatureSHA256,
		SigningKeyID:    authentication.SigningKeyID,
		ExpiresAt:       authentication.ExpiresAt,
	}}
}

func teamHostPolicyPlanSignatureAuditMetadata(authentication *teampolicyplan.SignatureAuthentication) map[string]any {
	if authentication == nil {
		return map[string]any{"planSignatureRequired": false}
	}
	return map[string]any{
		"planSignatureRequired": true, "planSignatureSha256": authentication.SignatureSHA256,
		"planSigningKeyId": authentication.SigningKeyID, "planSignatureSignedAt": authentication.SignedAt,
		"planSignatureExpiresAt": authentication.ExpiresAt,
	}
}

func teamHostPolicyPlanWithSignatureMetadata(authentication *teampolicyplan.SignatureAuthentication, extra map[string]any) map[string]any {
	metadata := teamHostPolicyPlanSignatureAuditMetadata(authentication)
	for key, value := range extra {
		metadata[key] = value
	}
	return metadata
}
