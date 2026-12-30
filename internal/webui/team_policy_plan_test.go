package webui

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
)

func TestTeamPolicyRolloutReceiptUIKeepsServerAndAgentEvidenceSeparate(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app := string(indexPayload), string(appPayload)
	for _, contract := range []string{
		`id="team-policy-rollout-receipt-select"`, `id="download-team-policy-rollout-receipt"`,
		`id="team-policy-rollout-receipt-status"`, "它故意不包含可变投递状态，也不证明 Agent 已收到或执行",
		`id="team-policy-rollout-agent-evidence-select"`, `id="download-team-policy-rollout-agent-evidence"`,
		`id="team-policy-rollout-agent-evidence-status"`, "缺失会明确保留为缺失", "设备 ID 与策略内容属于敏感审计数据",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("rollout receipt UI is missing %q", contract)
		}
	}
	for _, contract := range []string{
		"function validTeamHostPolicyRolloutReceiptList(payload)", "async function loadTeamHostPolicyRolloutReceipts(silent = false)",
		"async function downloadTeamHostPolicyRolloutReceipt()", "verified.serverTransitionOnly", "verified.agentExecutionProven",
		"function beginTeamHostPolicyRolloutRefresh()", "state.teamPolicyRolloutRefreshRemaining = 310", "setTimeout(async () =>", "}, 2000)",
		"pauseTeamHostPolicyRolloutRefresh()", "accountWorkspaceReadIsCurrent(read)",
		"function validTeamHostPolicyRolloutAgentEvidenceList(payload)", "function renderTeamHostPolicyRolloutAgentEvidence(managed)",
		"async function loadTeamHostPolicyRolloutAgentEvidence(silent = false)", "async function downloadTeamHostPolicyRolloutAgentEvidence()",
		`payload.currentComplianceProven !== false`, `payload.deliveryEvidenceIncluded !== false`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("rollout receipt or bounded refresh behavior is missing %q", contract)
		}
	}
	if strings.Contains(app, `verified.agentExecutionProven === true`) {
		t.Error("browser accepts a rollout receipt that claims Agent execution")
	}
}

func TestTeamPolicyPlanBrowserVerifierAdoptsOnlyCanonicalBoundedFiles(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not available")
	}
	encoded, _, err := teampolicyplan.Build("default", []teampolicyplan.Policy{
		{DeviceID: "host-<a>", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control", "files"}},
		{DeviceID: "host-b", AllowedCapabilities: []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(artifact, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(t.TempDir(), "plan-signing-key.json")
	publicPath := filepath.Join(t.TempDir(), "plan-trust-key.json")
	now := time.Date(2026, 7, 25, 8, 0, 0, 0, time.UTC)
	if _, err := teampolicyplan.GenerateSignatureKeyPair(privatePath, publicPath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := teampolicyplan.LoadSignatureSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	signature, authentication, err := signer.Sign(encoded, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	signatureArtifact := filepath.Join(t.TempDir(), "plan-signature.json")
	if err := os.WriteFile(signatureArtifact, signature, 0o600); err != nil {
		t.Fatal(err)
	}
	revisionDigest, err := store.TeamHostPolicyPlanRevisionDigest([]store.DeviceTrustPolicyPlanTarget{
		{Policy: store.DeviceTrustPolicyPlanEntry{DeviceID: "host-<a>", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control", "files"}}, ExpectedRevision: 1},
		{Policy: store.DeviceTrustPolicyPlanEntry{DeviceID: "host-b", AllowedCapabilities: []string{}}, ExpectedRevision: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, source, _, _ := runtime.Caller(0)
	validator := filepath.Join(filepath.Dir(source), "static", "team_policy_plan.js")
	script := `
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.btoa = value => Buffer.from(value, "binary").toString("base64");
const fs = require("node:fs");
const crypto = require("node:crypto");
const verifier = require(process.argv[1]);
const original = fs.readFileSync(process.argv[2]);
const signature = fs.readFileSync(process.argv[4]);
function headersFor(bytes) {
  const values = new Map([
    ["Content-Type", verifier.mediaType], ["Content-Length", String(bytes.length)],
    ["Content-Digest", "sha-256=:" + crypto.createHash("sha256").update(bytes).digest("base64") + ":"],
  ]);
  return { get: name => values.get(name) || "" };
}
function canonical(value) { return JSON.stringify(value).replace(/[<>&\u2028\u2029]/gu, character => ({"<":"\\u003c", ">":"\\u003e", "&":"\\u0026", "\u2028":"\\u2028", "\u2029":"\\u2029"})[character]); }
function rewrite(mutator) {
  const document = JSON.parse(original.toString("utf8")); mutator(document);
  document.policiesSha256 = crypto.createHash("sha256").update(Buffer.from(canonical(document.policies))).digest("hex");
  return Buffer.from(canonical(document));
}
(async () => {
  const adopted = await verifier.verify(new Uint8Array(original), { headers: headersFor(original), expectedDigest: crypto.createHash("sha256").update(original).digest("hex") });
  if (adopted.targetCount !== 2 || adopted.enforcedCount !== 1 || adopted.removedCount !== 1 || !adopted.instanceDigest) throw new Error("valid plan was not adopted");
  if (verifier.encodeBase64URL(new Uint8Array(original)) !== original.toString("base64url")) throw new Error("base64url encoding differs");
  const revisions = [{deviceId:"host-<a>",expectedRevision:1},{deviceId:"host-b",expectedRevision:1}];
  if (await verifier.revisionDigest(revisions) !== process.argv[3]) throw new Error("revision binding differs from Go");
	const signatureEvidence = await verifier.verifySignature(new Uint8Array(signature), adopted);
	if (signatureEvidence.signatureSha256 !== process.argv[5] || signatureEvidence.signingKeyId !== process.argv[6] ||
		signatureEvidence.fileSha256 !== adopted.fileSha256 || signatureEvidence.targetCount !== adopted.targetCount) throw new Error("signature envelope binding differs from Go");
	const signatureAttacks = [];
	const signatureUnknown = JSON.parse(signature.toString("utf8")); signatureUnknown.unknown = true; signatureAttacks.push(Buffer.from(canonical(signatureUnknown) + "\n"));
	signatureAttacks.push(signature.subarray(0, signature.length - 1));
	const signatureDigest = JSON.parse(signature.toString("utf8")); signatureDigest.signature.payloadSha256 = "0".repeat(64); signatureAttacks.push(Buffer.from(canonical(signatureDigest) + "\n"));
	for (const bytes of signatureAttacks) {
		let signatureRejected = false; try { await verifier.verifySignature(new Uint8Array(bytes), adopted); } catch { signatureRejected = true; }
		if (!signatureRejected) throw new Error("malformed signature envelope was adopted");
	}
  for (const invalid of [[...revisions].reverse(), [{deviceId:"host-<a>",expectedRevision:0}]]) {
    let revisionRejected = false; try { await verifier.revisionDigest(invalid); } catch { revisionRejected = true; }
    if (!revisionRejected) throw new Error("invalid revision binding was adopted");
  }
  const attacks = [];
  const unknown = JSON.parse(original.toString("utf8")); unknown.unexpected = true; attacks.push(["unknown", Buffer.from(canonical(unknown)), null]);
  attacks.push(["noncanonical", Buffer.concat([original, Buffer.from("\n")]), null]);
  const badDigest = JSON.parse(original.toString("utf8")); badDigest.policiesSha256 = "0".repeat(64); attacks.push(["policy digest", Buffer.from(canonical(badDigest)), null]);
  attacks.push(["capability order", rewrite(document => { document.policies[0].allowedCapabilities = ["control", "screen"]; }), null]);
  attacks.push(["removed ceiling", rewrite(document => { document.policies[1].maxTrustLease = "7d"; }), null]);
  attacks.push(["wrong expected digest", original, "0".repeat(64)]);
  for (const [name, bytes, expectedDigest] of attacks) {
    let rejected = false;
    try { await verifier.verify(new Uint8Array(bytes), expectedDigest ? { expectedDigest } : {}); } catch { rejected = true; }
    if (!rejected) throw new Error("malformed plan was adopted: " + name);
  }
  const badHeaders = headersFor(original); const originalGet = badHeaders.get; badHeaders.get = name => name === "Content-Length" ? "1" : originalGet(name);
  let rejected = false; try { await verifier.verify(new Uint8Array(original), { headers: badHeaders }); } catch { rejected = true; }
  if (!rejected) throw new Error("bad response headers were adopted");
})().catch(error => { console.error(error); process.exit(1); });`
	command := exec.Command("node", "-e", script, validator, artifact, revisionDigest, signatureArtifact, authentication.SignatureSHA256, authentication.SigningKeyID)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser team Host policy plan verifier failed: %v\n%s", err, output)
	}
}

func TestBrowserAuditTrustBundleMatchesGoAndRejectsAmbiguity(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not available")
	}
	directory := t.TempDir()
	keys := make([]auditexport.TrustKey, 0, 2)
	publicPaths := make([]string, 0, 2)
	for index := 0; index < 2; index++ {
		privatePath := filepath.Join(directory, "private-"+string(rune('a'+index))+".json")
		publicPath := filepath.Join(directory, "public-"+string(rune('a'+index))+".json")
		key, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Date(2026, 7, 27, index, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
		publicPaths = append(publicPaths, publicPath)
	}
	bundlePath := filepath.Join(directory, "audit-trust-bundle.json")
	bundle, err := auditexport.WriteTrustBundle(bundlePath, []auditexport.TrustKey{keys[1], keys[0]})
	if err != nil {
		t.Fatal(err)
	}
	single, err := auditexport.ReadTrustSet(publicPaths[0])
	if err != nil {
		t.Fatal(err)
	}
	goDiff, err := auditexport.DiffTrustKeys(keys, []auditexport.TrustKey{keys[1]})
	if err != nil {
		t.Fatal(err)
	}
	_, source, _, _ := runtime.Caller(0)
	validator := filepath.Join(filepath.Dir(source), "static", "team_policy_plan.js")
	script := `
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.btoa = value => Buffer.from(value, "binary").toString("base64");
const fs = require("node:fs");
const verifier = require(process.argv[1]);
const bundleBytes = fs.readFileSync(process.argv[2]);
const keyOneBytes = fs.readFileSync(process.argv[3]);
const keyTwoBytes = fs.readFileSync(process.argv[4]);
function canonical(value) { return JSON.stringify(value).replace(/[<>&\u2028\u2029]/gu, character => ({"<":"\\u003c", ">":"\\u003e", "&":"\\u0026", "\u2028":"\\u2028", "\u2029":"\\u2029"})[character]); }
(async () => {
  const bundle = await verifier.parseAuditTrustBundle(new Uint8Array(bundleBytes));
  if (bundle.keySetId !== process.argv[5] || bundle.keys.length !== 2 || bundle.keys[0].keyId >= bundle.keys[1].keyId)
    throw new Error("browser bundle differs from Go");
  const material = await verifier.parseAuditTrustMaterial(new Uint8Array(bundleBytes));
  if (material.sourceFormat !== "openfield-audit-trust-bundle" || material.keySetId !== process.argv[5] || material.keys.length !== 2)
    throw new Error("bundle material was not normalized");
  const keyOne = await verifier.parseAuditTrustMaterial(new Uint8Array(keyOneBytes));
  const keyTwo = await verifier.parseAuditTrustMaterial(new Uint8Array(keyTwoBytes));
  if (keyOne.sourceFormat !== "openfield-audit-trust-key" || keyOne.keySetId !== process.argv[6] || keyOne.keys.length !== 1)
    throw new Error("single-key material differs from Go");
  const recomputed = await verifier.auditTrustKeySetID([keyTwo.keys[0], keyOne.keys[0]]);
  if (recomputed !== process.argv[5]) throw new Error("combined key-set ID differs from Go");
  const diff = await verifier.auditTrustKeySetDiff([keyTwo.keys[0], keyOne.keys[0]], [keyTwo.keys[0]]);
  if (!diff.changed || diff.currentKeySetId !== process.argv[7] || diff.candidateKeySetId !== process.argv[8] ||
      diff.addedKeyIds.length !== 0 || diff.retainedKeyIds.join("") !== process.argv[9] || diff.removedKeyIds.join("") !== process.argv[10])
    throw new Error("browser trust-set diff differs from Go");
  const reverseDiff = await verifier.auditTrustKeySetDiff([keyOne.keys[0], keyTwo.keys[0]], [keyTwo.keys[0]]);
  if (JSON.stringify(diff) !== JSON.stringify(reverseDiff)) throw new Error("trust-set diff depends on input order");
  const initial = await verifier.auditTrustKeySetDiff([], [keyOne.keys[0]]);
  if (!initial.changed || initial.currentKeySetId !== "" || initial.addedKeyIds[0] !== keyOne.keys[0].keyId || initial.removedKeyIds.length)
    throw new Error("initial trust-set diff is invalid");
  let assembledRejected = false;
  try { await verifier.auditTrustKeySetID([JSON.parse(keyOneBytes.toString("utf8"))]); } catch { assembledRejected = true; }
  if (!assembledRejected) throw new Error("hand-assembled key handle entered a key set");
  let assembledDiffRejected = false;
  try { await verifier.auditTrustKeySetDiff([JSON.parse(keyOneBytes.toString("utf8"))], [keyTwo.keys[0]]); } catch { assembledDiffRejected = true; }
  if (!assembledDiffRejected) throw new Error("hand-assembled key handle entered a trust-set diff");
  let emptyCandidateRejected = false;
  try { await verifier.auditTrustKeySetDiff([keyOne.keys[0]], []); } catch { emptyCandidateRejected = true; }
  if (!emptyCandidateRejected) throw new Error("empty candidate trust set entered a diff");

  const document = JSON.parse(bundleBytes.toString("utf8"));
  const attacks = [];
  attacks.push(bundleBytes.subarray(0, bundleBytes.length - 1));
  attacks.push(Buffer.alloc(verifier.maxAuditTrustBundleBytes + 1, 65));
  attacks.push(Buffer.from(canonical({...document, unknown:true}) + "\n"));
  attacks.push(Buffer.from(canonical({...document, keySetId:"sha256-" + "A".repeat(43)}) + "\n"));
  attacks.push(Buffer.from(canonical({...document, keys:[...document.keys].reverse()}) + "\n"));
  attacks.push(Buffer.from(canonical({...document, keys:[document.keys[0], document.keys[0]]}) + "\n"));
  attacks.push(Buffer.from(canonical({...document, keys:[{...document.keys[0], privateSeed:"secret"}, document.keys[1]]}) + "\n"));
  for (const bytes of attacks) {
    let rejected = false; try { await verifier.parseAuditTrustBundle(new Uint8Array(bytes)); } catch { rejected = true; }
    if (!rejected) throw new Error("malformed audit trust bundle was adopted");
  }
  let formatRejected = false;
  try { await verifier.parseAuditTrustMaterial(new Uint8Array(Buffer.from('{"format":"unknown"}\n'))); } catch { formatRejected = true; }
  if (!formatRejected) throw new Error("unknown trust material format was adopted");
})().catch(error => { console.error(error); process.exit(1); });`
	command := exec.Command("node", "-e", script, validator, bundlePath, publicPaths[0], publicPaths[1], bundle.KeySetID, single.KeySetID,
		goDiff.CurrentKeySetID, goDiff.CandidateKeySetID, goDiff.RetainedKeyIDs[0], goDiff.RemovedKeyIDs[0])
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser audit trust bundle verifier failed: %v\n%s", err, output)
	}
}

func TestTeamPolicyPlanBrowserVerifierChecksApprovalReceiptBeforeDownload(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not available")
	}
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "audit-signing.json")
	publicPath := filepath.Join(directory, "audit-trust.json")
	wrongPrivatePath := filepath.Join(directory, "wrong-audit-signing.json")
	wrongPublicPath := filepath.Join(directory, "wrong-audit-trust.json")
	now := time.Date(2026, 7, 25, 10, 0, 0, 0, time.UTC)
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, now); err != nil {
		t.Fatal(err)
	}
	if _, err := auditexport.GenerateSigningKeyPair(wrongPrivatePath, wrongPublicPath, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	receipt, verification, err := signer.SignApprovalReceipt(auditexport.ApprovalReceiptSource{
		InstanceID: "browser-private-instance", ApprovalID: "policy-approval-AbCdEf0123456789", Status: "applied",
		FileSHA256: strings.Repeat("1", 64), PoliciesSHA256: strings.Repeat("2", 64), RevisionsSHA256: strings.Repeat("3", 64), TargetCount: 2,
		PreparedBy: "browser-private-preparer", PreparedAt: now, ApprovalExpiresAt: now.Add(15 * time.Minute),
		ApprovedBy: "browser-private-approver", ApprovedAt: now.Add(time.Minute), AppliedBy: "browser-private-applier", AppliedAt: now.Add(2 * time.Minute),
		PlanSignatureSHA256: strings.Repeat("4", 64), PlanSigningKeyID: signer.KeyID(), PlanSignatureExpiresAt: now.Add(20 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(directory, "approval.receipt.signed.json")
	if err := os.WriteFile(receiptPath, receipt, 0o600); err != nil {
		t.Fatal(err)
	}
	_, source, _, _ := runtime.Caller(0)
	validator := filepath.Join(filepath.Dir(source), "static", "team_policy_plan.js")
	script := `
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.btoa = value => Buffer.from(value, "binary").toString("base64");
const fs = require("node:fs");
const crypto = require("node:crypto");
const verifier = require(process.argv[1]);
const receipt = fs.readFileSync(process.argv[2]);
const trustKeyFile = fs.readFileSync(process.argv[5]);
const wrongTrustKeyFile = fs.readFileSync(process.argv[6]);
function canonical(value) { return JSON.stringify(value).replace(/[<>&\u2028\u2029]/gu, character => ({"<":"\\u003c", ">":"\\u003e", "&":"\\u0026", "\u2028":"\\u2028", "\u2029":"\\u2029"})[character]); }
function headersFor(bytes) {
  const document = JSON.parse(bytes.toString("utf8"));
  const values = new Map([
    ["Content-Type", verifier.approvalReceiptMediaType], ["Content-Length", String(bytes.length)],
    ["Content-Digest", "sha-256=:" + crypto.createHash("sha256").update(bytes).digest("base64") + ":"],
    ["X-OpenField-Approval-Id", document.payload.approvalId], ["X-OpenField-Approval-Receipt-Key-Id", document.signature.keyId],
  ]);
  return { get: name => values.get(name) || "" };
}
(async () => {
  const verified = await verifier.verifyApprovalReceipt(new Uint8Array(receipt), {headers: headersFor(receipt), expectedDigest: process.argv[3]});
  if (verified.approvalId !== "policy-approval-AbCdEf0123456789" || verified.targetCount !== 2 || !verified.planSignatureBound ||
      verified.receiptSigningKeyId !== process.argv[4] || verified.signatureCryptographicallyVerified !== false || verified.offlineVerificationRequired !== true)
    throw new Error("valid receipt was not adopted with an explicit offline-verification boundary");
  const trustKey = await verifier.parseAuditTrustKey(new Uint8Array(trustKeyFile));
  const trusted = await verifier.verifyApprovalReceipt(new Uint8Array(receipt), {headers: headersFor(receipt), trustKey});
  if (!trusted.signatureCryptographicallyVerified || !trusted.signatureTrusted || trusted.offlineVerificationRequired || trustKey.keyId !== process.argv[4])
    throw new Error("independently loaded audit trust key did not verify the receipt");
  const trustDocument = JSON.parse(trustKeyFile.toString("utf8"));
  const trustAttacks = [];
  const unknownTrust = {...trustDocument, unexpected: true}; trustAttacks.push(Buffer.from(canonical(unknownTrust) + "\n"));
  const wrongKeyId = {...trustDocument, keyId: "ed25519-" + "A".repeat(43)}; trustAttacks.push(Buffer.from(canonical(wrongKeyId) + "\n"));
  const privateField = {...trustDocument, privateSeed: "secret"}; trustAttacks.push(Buffer.from(canonical(privateField) + "\n"));
  trustAttacks.push(trustKeyFile.subarray(0, trustKeyFile.length - 1), Buffer.alloc(verifier.maxAuditTrustKeyBytes + 1, 65));
  for (const bytes of trustAttacks) {
    let rejected = false; try { await verifier.parseAuditTrustKey(new Uint8Array(bytes)); } catch { rejected = true; }
    if (!rejected) throw new Error("malformed audit trust key was adopted");
  }
  const attacks = [];
  const unknown = JSON.parse(receipt.toString("utf8")); unknown.payload.unknown = true; attacks.push(Buffer.from(canonical(unknown) + "\n"));
  attacks.push(receipt.subarray(0, receipt.length - 1));
  const digest = JSON.parse(receipt.toString("utf8")); digest.signature.payloadSha256 = "0".repeat(64); attacks.push(Buffer.from(canonical(digest) + "\n"));
  for (const bytes of attacks) {
    let rejected = false; try { await verifier.verifyApprovalReceipt(new Uint8Array(bytes)); } catch { rejected = true; }
    if (!rejected) throw new Error("malformed approval receipt was adopted");
  }
  const signatureOnly = JSON.parse(receipt.toString("utf8"));
  signatureOnly.signature.value = (signatureOnly.signature.value[0] === "A" ? "B" : "A") + signatureOnly.signature.value.slice(1);
  const structurallyValidButUnverified = Buffer.from(canonical(signatureOnly) + "\n");
  const local = await verifier.verifyApprovalReceipt(new Uint8Array(structurallyValidButUnverified));
  if (local.signatureCryptographicallyVerified !== false || local.offlineVerificationRequired !== true) throw new Error("browser overstated signature verification");
  let signatureRejected = false; try { await verifier.verifyApprovalReceipt(new Uint8Array(structurallyValidButUnverified), {trustKey}); } catch { signatureRejected = true; }
  if (!signatureRejected) throw new Error("trusted verification accepted a modified signature");
  let assembledRejected = false; try { await verifier.verifyApprovalReceipt(new Uint8Array(receipt), {trustKey: JSON.parse(trustKeyFile.toString("utf8"))}); } catch { assembledRejected = true; }
  if (!assembledRejected) throw new Error("unparsed trust key object was adopted");
  const wrongTrustKey = await verifier.parseAuditTrustKey(new Uint8Array(wrongTrustKeyFile));
  let wrongSignerRejected = false; try { await verifier.verifyApprovalReceipt(new Uint8Array(receipt), {trustKey: wrongTrustKey}); } catch { wrongSignerRejected = true; }
  if (!wrongSignerRejected) throw new Error("valid but non-matching audit trust key was adopted");
  const badHeaders = headersFor(receipt); const get = badHeaders.get;
  badHeaders.get = name => name === "X-OpenField-Approval-Id" ? "policy-approval-0000000000000000" : get(name);
  let headerRejected = false; try { await verifier.verifyApprovalReceipt(new Uint8Array(receipt), {headers: badHeaders}); } catch { headerRejected = true; }
  if (!headerRejected) throw new Error("mismatched approval receipt headers were adopted");
})().catch(error => { console.error(error); process.exit(1); });`
	command := exec.Command("node", "-e", script, validator, receiptPath, verification.FileDigestSHA256, signer.KeyID(), publicPath, wrongPublicPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser approval receipt verifier failed: %v\n%s", err, output)
	}
}

func TestBrowserVerifierChecksSecurityResetApprovalReceiptBeforeDownload(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not available")
	}
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "audit-signing.json")
	publicPath := filepath.Join(directory, "audit-trust.json")
	now := time.Date(2026, 7, 26, 10, 0, 0, 0, time.UTC)
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	receipt, verification, err := signer.SignSecurityResetApprovalReceipt(auditexport.SecurityResetApprovalReceiptSource{
		InstanceID: "browser-private-reset-instance", ApprovalID: "reset-approval-AbCdEf0123456789", Status: "issued",
		TargetUserID: "browser-private-reset-target", ResetID: "browser-private-reset-id", ResetLifetimeSeconds: 3600,
		PreparedBy: "browser-private-reset-preparer", PreparedAuthenticationMethod: "passkey", PreparedAt: now, ApprovalExpiresAt: now.Add(15 * time.Minute),
		ApprovedBy: "browser-private-reset-approver", ApprovedAuthenticationMethod: "totp", ApprovedAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(directory, "security-reset-approval.receipt.signed.json")
	if err := os.WriteFile(receiptPath, receipt, 0o600); err != nil {
		t.Fatal(err)
	}
	_, source, _, _ := runtime.Caller(0)
	validator := filepath.Join(filepath.Dir(source), "static", "team_policy_plan.js")
	script := `
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.btoa = value => Buffer.from(value, "binary").toString("base64");
const fs = require("node:fs");
const crypto = require("node:crypto");
const verifier = require(process.argv[1]);
const receipt = fs.readFileSync(process.argv[2]);
const trustKeyFile = fs.readFileSync(process.argv[5]);
function canonical(value) { return JSON.stringify(value).replace(/[<>&\u2028\u2029]/gu, character => ({"<":"\\u003c", ">":"\\u003e", "&":"\\u0026", "\u2028":"\\u2028", "\u2029":"\\u2029"})[character]); }
function headersFor(bytes) {
  const document = JSON.parse(bytes.toString("utf8"));
  const values = new Map([
    ["Content-Type", verifier.securityResetApprovalReceiptMediaType], ["Content-Length", String(bytes.length)],
    ["Content-Digest", "sha-256=:" + crypto.createHash("sha256").update(bytes).digest("base64") + ":"],
    ["X-OpenField-Security-Reset-Approval-Id", document.payload.approvalId],
    ["X-OpenField-Security-Reset-Approval-Receipt-Key-Id", document.signature.keyId],
  ]);
  return { get: name => values.get(name) || "" };
}

(async () => {
  const verified = await verifier.verifySecurityResetApprovalReceipt(new Uint8Array(receipt), {headers: headersFor(receipt), expectedDigest: process.argv[3]});
  if (verified.approvalId !== "reset-approval-AbCdEf0123456789" || verified.resetLifetimeSeconds !== 3600 || !verified.distinctAccounts ||
      verified.preparedAuthenticationMethod !== "passkey" || verified.approvedAuthenticationMethod !== "totp" ||
      verified.receiptSigningKeyId !== process.argv[4] || verified.signatureCryptographicallyVerified !== false || verified.offlineVerificationRequired !== true)
    throw new Error("valid security reset receipt was not adopted with an explicit offline-verification boundary");
  const trustKey = await verifier.parseAuditTrustKey(new Uint8Array(trustKeyFile));
  const trusted = await verifier.verifySecurityResetApprovalReceipt(new Uint8Array(receipt), {headers: headersFor(receipt), trustKey});
  if (!trusted.signatureCryptographicallyVerified || !trusted.signatureTrusted || trusted.offlineVerificationRequired || trustKey.keyId !== process.argv[4])
    throw new Error("independently loaded audit trust key did not verify the security reset receipt");
  const attacks = [];
  const unknown = JSON.parse(receipt.toString("utf8")); unknown.payload.unknown = true; attacks.push(Buffer.from(canonical(unknown) + "\n"));
  attacks.push(receipt.subarray(0, receipt.length - 1));
  const sameAccount = JSON.parse(receipt.toString("utf8")); sameAccount.payload.authorization.approvedActorDigest = sameAccount.payload.authorization.preparedActorDigest; attacks.push(Buffer.from(canonical(sameAccount) + "\n"));
  const weak = JSON.parse(receipt.toString("utf8")); weak.payload.authorization.approvedAuthenticationMethod = "password"; attacks.push(Buffer.from(canonical(weak) + "\n"));
  const digest = JSON.parse(receipt.toString("utf8")); digest.signature.payloadSha256 = "0".repeat(64); attacks.push(Buffer.from(canonical(digest) + "\n"));
  for (const bytes of attacks) {
    let rejected = false; try { await verifier.verifySecurityResetApprovalReceipt(new Uint8Array(bytes)); } catch { rejected = true; }
    if (!rejected) throw new Error("malformed security reset approval receipt was adopted");
  }
  const signatureOnly = JSON.parse(receipt.toString("utf8"));
  signatureOnly.signature.value = (signatureOnly.signature.value[0] === "A" ? "B" : "A") + signatureOnly.signature.value.slice(1);
  const local = await verifier.verifySecurityResetApprovalReceipt(new Uint8Array(Buffer.from(canonical(signatureOnly) + "\n")));
  if (local.signatureCryptographicallyVerified !== false || local.offlineVerificationRequired !== true) throw new Error("browser overstated signature verification");
  let signatureRejected = false; try { await verifier.verifySecurityResetApprovalReceipt(new Uint8Array(Buffer.from(canonical(signatureOnly) + "\n")), {trustKey}); } catch { signatureRejected = true; }
  if (!signatureRejected) throw new Error("trusted verification accepted a modified security reset signature");
  const badHeaders = headersFor(receipt); const get = badHeaders.get;
  badHeaders.get = name => name === "X-OpenField-Security-Reset-Approval-Id" ? "reset-approval-0000000000000000" : get(name);
  let headerRejected = false; try { await verifier.verifySecurityResetApprovalReceipt(new Uint8Array(receipt), {headers: badHeaders}); } catch { headerRejected = true; }
  if (!headerRejected) throw new Error("mismatched security reset receipt headers were adopted");
})().catch(error => { console.error(error); process.exit(1); });`
	command := exec.Command("node", "-e", script, validator, receiptPath, verification.FileDigestSHA256, signer.KeyID(), publicPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser security reset approval receipt verifier failed: %v\n%s", err, output)
	}
}

func TestBrowserVerifierChecksAccountErasureReceiptBeforeDownload(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not available")
	}
	directory := t.TempDir()
	privatePath, publicPath := filepath.Join(directory, "audit-signing.json"), filepath.Join(directory, "audit-trust.json")
	now := time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	receipt, verification, err := signer.SignAccountErasureReceipt(auditexport.AccountErasureReceiptSource{
		InstanceID: "browser-erasure-instance", ApprovalID: "erasure-approval-AbCdEf0123456789", Status: "applied",
		TargetUserID: "browser-erasure-target", StateToken: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		SchemaVersion: 36, RetentionPolicyID: "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", RetentionDisclosureVersion: 3,
		RowsErased: 5, RowsPseudonymized: 3, RowsRetained: 2, PreparedBy: "browser-erasure-preparer",
		PreparedAuthenticationMethod: "passkey", PreparedAt: now, ApprovalExpiresAt: now.Add(15 * time.Minute),
		ApprovedBy: "browser-erasure-approver", ApprovedAuthenticationMethod: "totp", ApprovedAt: now.Add(time.Minute),
		TombstoneUsername: "erased-browser-tombstone",
	})
	if err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(directory, "account-erasure.receipt.signed.json")
	if err := os.WriteFile(receiptPath, receipt, 0o600); err != nil {
		t.Fatal(err)
	}
	_, source, _, _ := runtime.Caller(0)
	validator := filepath.Join(filepath.Dir(source), "static", "team_policy_plan.js")
	script := `
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.btoa = value => Buffer.from(value, "binary").toString("base64");
const fs = require("node:fs"), crypto = require("node:crypto"), verifier = require(process.argv[1]);
const receipt = fs.readFileSync(process.argv[2]), trustBytes = fs.readFileSync(process.argv[5]);
function canonical(value) { return JSON.stringify(value).replace(/[<>&\u2028\u2029]/gu, character => ({"<":"\\u003c", ">":"\\u003e", "&":"\\u0026", "\u2028":"\\u2028", "\u2029":"\\u2029"})[character]); }
function headersFor(bytes) { const document = JSON.parse(bytes.toString("utf8")); const values = new Map([
  ["Content-Type", verifier.accountErasureReceiptMediaType], ["Content-Length", String(bytes.length)],
  ["Content-Digest", "sha-256=:" + crypto.createHash("sha256").update(bytes).digest("base64") + ":"],
  ["X-OpenField-Account-Erasure-Approval-Id", document.payload.approvalId],
  ["X-OpenField-Account-Erasure-Receipt-Key-Id", document.signature.keyId],
]); return {get:name => values.get(name) || ""}; }
(async () => {
  const local = await verifier.verifyAccountErasureReceipt(new Uint8Array(receipt), {headers:headersFor(receipt), expectedDigest:process.argv[3]});
  if (local.approvalId !== "erasure-approval-AbCdEf0123456789" || local.rowsErased !== 5 || local.retentionDisclosureVersion !== 3 ||
      !local.distinctAccounts || local.signatureCryptographicallyVerified || !local.offlineVerificationRequired) throw new Error("valid local erasure receipt boundary failed");
  const trustKey = await verifier.parseAuditTrustKey(new Uint8Array(trustBytes));
  const trusted = await verifier.verifyAccountErasureReceipt(new Uint8Array(receipt), {headers:headersFor(receipt), trustKey});
  if (!trusted.signatureTrusted || trusted.offlineVerificationRequired || trusted.receiptSigningKeyId !== process.argv[4]) throw new Error("trusted erasure receipt failed");
  const attacks = [];
  const unknown = JSON.parse(receipt); unknown.payload.unknown = true; attacks.push(Buffer.from(canonical(unknown) + "\n"));
  const same = JSON.parse(receipt); same.payload.authorization.approvedActorDigest = same.payload.target.accountDigest; attacks.push(Buffer.from(canonical(same) + "\n"));
  const count = JSON.parse(receipt); count.payload.impact.rowsErased = -1; attacks.push(Buffer.from(canonical(count) + "\n"));
  const policy = JSON.parse(receipt); policy.payload.binding.retentionPolicyId = "sha256-" + "A".repeat(43); attacks.push(Buffer.from(canonical(policy) + "\n"));
  for (const bytes of attacks) { let rejected=false; try { await verifier.verifyAccountErasureReceipt(new Uint8Array(bytes)); } catch { rejected=true; } if (!rejected) throw new Error("attack accepted"); }
  const badHeaders = headersFor(receipt), get = badHeaders.get; badHeaders.get = name => name === "X-OpenField-Account-Erasure-Approval-Id" ? "erasure-approval-0000000000000000" : get(name);
  let rejected=false; try { await verifier.verifyAccountErasureReceipt(new Uint8Array(receipt), {headers:badHeaders}); } catch { rejected=true; } if (!rejected) throw new Error("bad headers accepted");
})().catch(error => { console.error(error); process.exit(1); });`
	command := exec.Command("node", "-e", script, validator, receiptPath, verification.FileDigestSHA256, signer.KeyID(), publicPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser account erasure receipt verifier failed: %v\n%s", err, output)
	}
}

func TestBrowserVerifierChecksRolloutReceiptAndServerOnlyBoundary(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not available")
	}
	directory := t.TempDir()
	privatePath, publicPath := filepath.Join(directory, "audit-signing.json"), filepath.Join(directory, "audit-trust.json")
	now := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	receipt, verification, err := signer.SignRolloutReceipt(auditexport.RolloutReceiptSource{
		InstanceID: "browser-private-rollout-instance", RolloutID: "policy-rollout-AbCdEf0123456789", ApprovalID: "policy-approval-AbCdEf0123456789",
		Status: "failed", FailureCode: "stale_revision", FileSHA256: strings.Repeat("1", 64), PoliciesSHA256: strings.Repeat("2", 64),
		RevisionsSHA256: strings.Repeat("3", 64), TargetCount: 2, PreparedBy: "browser-private-preparer", PreparedAt: now,
		ApprovalExpiresAt: now.Add(15 * time.Minute), ApprovedBy: "browser-private-approver", ApprovedAt: now.Add(time.Minute),
		ScheduledBy: "browser-private-scheduler", CreatedAt: now.Add(2 * time.Minute), ScheduledFor: now.Add(3 * time.Minute), CompletedAt: now.Add(3 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(directory, "rollout.receipt.signed.json")
	if err := os.WriteFile(receiptPath, receipt, 0o600); err != nil {
		t.Fatal(err)
	}
	_, source, _, _ := runtime.Caller(0)
	validator := filepath.Join(filepath.Dir(source), "static", "team_policy_plan.js")
	script := `
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.btoa = value => Buffer.from(value, "binary").toString("base64");
const fs = require("node:fs");
const crypto = require("node:crypto");
const verifier = require(process.argv[1]);
const receipt = fs.readFileSync(process.argv[2]);
const trustKeyFile = fs.readFileSync(process.argv[5]);
function canonical(value) { return JSON.stringify(value).replace(/[<>&\u2028\u2029]/gu, character => ({"<":"\\u003c", ">":"\\u003e", "&":"\\u0026", "\u2028":"\\u2028", "\u2029":"\\u2029"})[character]); }
function headersFor(bytes) {
  const document = JSON.parse(bytes.toString("utf8"));
  const values = new Map([
    ["Content-Type", verifier.rolloutReceiptMediaType], ["Content-Length", String(bytes.length)],
    ["Content-Digest", "sha-256=:" + crypto.createHash("sha256").update(bytes).digest("base64") + ":"],
    ["X-OpenField-Rollout-Id", document.payload.rolloutId], ["X-OpenField-Rollout-Receipt-Key-Id", document.signature.keyId],
    ["X-OpenField-Evidence-Scope", "server-transition-only"],
  ]);
  return { get: name => values.get(name) || "" };
}
(async () => {
  const verified = await verifier.verifyRolloutReceipt(new Uint8Array(receipt), {headers: headersFor(receipt), expectedDigest: process.argv[3]});
  if (verified.rolloutId !== "policy-rollout-AbCdEf0123456789" || verified.status !== "failed" || verified.failureCode !== "stale_revision" ||
      verified.terminalActorKind !== "local_scheduler" || verified.terminalActorDigest !== "" ||
      !verified.serverTransitionOnly || verified.agentExecutionProven || verified.receiptSigningKeyId !== process.argv[4] ||
      verified.signatureCryptographicallyVerified || !verified.offlineVerificationRequired) throw new Error("valid rollout receipt or evidence boundary was not adopted");
  const trustKey = await verifier.parseAuditTrustKey(new Uint8Array(trustKeyFile));
  const trusted = await verifier.verifyRolloutReceipt(new Uint8Array(receipt), {headers: headersFor(receipt), trustKey});
  if (!trusted.signatureCryptographicallyVerified || !trusted.signatureTrusted || trusted.offlineVerificationRequired) throw new Error("independent trust key did not verify rollout receipt");
  const attacks = [];
  const unknown = JSON.parse(receipt.toString("utf8")); unknown.payload.unknown = true; attacks.push(Buffer.from(canonical(unknown) + "\n"));
  attacks.push(receipt.subarray(0, receipt.length - 1));
  const delivered = JSON.parse(receipt.toString("utf8")); delivered.payload.deliveryStatus = "completed"; attacks.push(Buffer.from(canonical(delivered) + "\n"));
  const failure = JSON.parse(receipt.toString("utf8")); failure.payload.failureCode = "network"; attacks.push(Buffer.from(canonical(failure) + "\n"));
  const early = JSON.parse(receipt.toString("utf8")); early.payload.schedule.completedAt = early.payload.schedule.createdAt; attacks.push(Buffer.from(canonical(early) + "\n"));
  const fakeActor = JSON.parse(receipt.toString("utf8")); fakeActor.payload.schedule.terminalActorDigest = "1".repeat(64); attacks.push(Buffer.from(canonical(fakeActor) + "\n"));
  const digest = JSON.parse(receipt.toString("utf8")); digest.signature.payloadSha256 = "0".repeat(64); attacks.push(Buffer.from(canonical(digest) + "\n"));
  for (const bytes of attacks) {
    let rejected = false; try { await verifier.verifyRolloutReceipt(new Uint8Array(bytes)); } catch { rejected = true; }
    if (!rejected) throw new Error("malformed rollout receipt was adopted");
  }
  const badHeaders = headersFor(receipt); const get = badHeaders.get;
  badHeaders.get = name => name === "X-OpenField-Evidence-Scope" ? "agent-execution" : get(name);
  let headerRejected = false; try { await verifier.verifyRolloutReceipt(new Uint8Array(receipt), {headers: badHeaders}); } catch { headerRejected = true; }
  if (!headerRejected) throw new Error("mismatched rollout evidence scope was adopted");
  const signatureOnly = JSON.parse(receipt.toString("utf8")); signatureOnly.signature.value = (signatureOnly.signature.value[0] === "A" ? "B" : "A") + signatureOnly.signature.value.slice(1);
  const modified = Buffer.from(canonical(signatureOnly) + "\n");
  const local = await verifier.verifyRolloutReceipt(new Uint8Array(modified));
  if (local.signatureCryptographicallyVerified || !local.offlineVerificationRequired) throw new Error("browser overstated rollout signature verification");
  let signatureRejected = false; try { await verifier.verifyRolloutReceipt(new Uint8Array(modified), {trustKey}); } catch { signatureRejected = true; }
  if (!signatureRejected) throw new Error("trusted verification accepted modified rollout signature");
})().catch(error => { console.error(error); process.exit(1); });`
	command := exec.Command("node", "-e", script, validator, receiptPath, verification.FileDigestSHA256, signer.KeyID(), publicPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser rollout receipt verifier failed: %v\n%s", err, output)
	}
}
