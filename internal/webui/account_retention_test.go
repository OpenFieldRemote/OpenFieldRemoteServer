package webui

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
)

func TestAccountRetentionBrowserValidatorMatchesGoAndFailsClosed(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not available")
	}
	now := time.Date(2026, 7, 30, 21, 30, 0, 123000000, time.UTC)
	policy := accountretention.Policy{RecoveryWorkflowRetentionDays: 90}
	attempt := now.Add(-time.Minute)
	status := accountretention.InitialEnforcementStatus(policy)
	status.State, status.LastAttemptAt, status.LastSuccessAt = "ready", &attempt, &attempt
	status.LastDeletedApprovals, status.LastDeletedResets = 3, 2
	encoded, verification, err := accountretention.Build(now, "0.4.223-alpha", policy, status)
	if err != nil {
		t.Fatal(err)
	}
	disabled, disabledVerification, err := accountretention.Build(now, "0.4.223-alpha", accountretention.Policy{}, accountretention.InitialEnforcementStatus(accountretention.Policy{}))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	artifact := filepath.Join(directory, "retention.json")
	if err := os.WriteFile(artifact, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	disabledArtifact := filepath.Join(directory, "retention-disabled.json")
	if err := os.WriteFile(disabledArtifact, disabled, 0o600); err != nil {
		t.Fatal(err)
	}
	_, source, _, _ := runtime.Caller(0)
	module := filepath.Join(filepath.Dir(source), "static", "account_retention.js")
	script := `
globalThis.crypto = require("node:crypto").webcrypto;
globalThis.btoa = value => Buffer.from(value, "binary").toString("base64");
const fs = require("node:fs");
const crypto = require("node:crypto");
const validator = require(process.argv[1]);
const original = fs.readFileSync(process.argv[2]);
function headersFor(bytes, overrides={}) {
  const disclosure = JSON.parse(bytes.toString("utf8"));
  const values = new Map([
    ["Content-Type", "application/vnd.openfield.account-retention+json; version=3; charset=utf-8"],
    ["Content-Length", String(bytes.length)],
    ["Content-Digest", "sha-256=:" + crypto.createHash("sha256").update(bytes).digest("base64") + ":"],
    ["X-OpenField-Account-Retention-Policy-Id", disclosure.policyId],
    ["X-OpenField-Account-Retention-Entries", "9"],
    ["X-OpenField-Account-Retention-Recovery-Workflow-Enforced", String(disclosure.enforcement.state === "ready")],
    ["X-OpenField-Account-Retention-Enforcement-State", disclosure.enforcement.state],
    ["X-OpenField-Account-Retention-Erasure-Ready", "false"],
  ]);
  for (const [key, value] of Object.entries(overrides)) values.set(key, value);
  return {get: key => values.get(key) || ""};
}
(async () => {
  const verified = await validator.validate(new Uint8Array(original), headersFor(original));
  if (verified.policyId !== process.argv[4] || verified.disclosure.entries.length !== 9 || verified.policy.recoveryWorkflowRetentionDays !== 90 ||
      verified.enforcementState !== "ready" || verified.recoveryWorkflowEnforced !== true || verified.erasureReady !== false) throw new Error("valid disclosure not adopted");
  const disabled = fs.readFileSync(process.argv[3]);
  const disabledVerified = await validator.validate(new Uint8Array(disabled), headersFor(disabled));
  if (disabledVerified.policyId !== process.argv[5] || disabledVerified.policy.recoveryWorkflowEnabled !== false ||
      disabledVerified.enforcementState !== "disabled" || disabledVerified.recoveryWorkflowEnforced !== false) throw new Error("disabled disclosure not adopted");
  const attacks = [];
  const changed = JSON.parse(original.toString("utf8")); changed.entries[3].maximumSeconds = 91 * 86400; attacks.push(["changed policy", Buffer.from(JSON.stringify(changed)), {}]);
  const unknown = JSON.parse(original.toString("utf8")); unknown.unexpected = true; attacks.push(["unknown field", Buffer.from(JSON.stringify(unknown)), {}]);
  attacks.push(["header policy", original, {"X-OpenField-Account-Retention-Policy-Id":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]);
  attacks.push(["erasure claim", original, {"X-OpenField-Account-Retention-Erasure-Ready":"true"}]);
  attacks.push(["enforcement header", original, {"X-OpenField-Account-Retention-Enforcement-State":"degraded"}]);
  const impossible = JSON.parse(original.toString("utf8")); impossible.enforcement.state = "waiting"; attacks.push(["impossible waiting", Buffer.from(JSON.stringify(impossible)), {}]);
  attacks.push(["trailing", Buffer.concat([original, Buffer.from("\n")]), {}]);
  for (const [name, bytes, headers] of attacks) {
    let rejected = false;
    try { await validator.validate(new Uint8Array(bytes), headersFor(bytes, headers)); } catch { rejected = true; }
    if (!rejected) throw new Error(name + " passed");
  }
})().catch(error => { console.error(error); process.exit(1); });`
	command := exec.Command("node", "-e", script, module, artifact, disabledArtifact, verification.PolicyID, disabledVerification.PolicyID)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser retention validator failed: %v\n%s", err, output)
	}
}

func TestAccountRetentionDisclosureShowsImplementedLocalErasureBoundaries(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	modulePayload, err := assets.ReadFile("static/account_retention.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app, module := string(indexPayload), string(appPayload), string(modulePayload)
	for _, required := range []string{
		`id="account-retention-card"`, `id="account-retention-list"`, `id="refresh-account-retention"`,
		`id="account-retention-status"`, `/account_retention.js`, "数据留存披露", "不是独立签名、法律意见或全局删除证明",
		`OPENFIELD_ACCOUNT_RECOVERY_WORKFLOW_RETENTION_DAYS=30..3650`, "本机账号擦除的必要前提",
	} {
		if !strings.Contains(index, required) {
			t.Errorf("retention markup missing %q", required)
		}
	}
	for _, required := range []string{
		`/api/v1/auth/account-data/retention`, `globalThis.OpenFieldAccountRetention`, `loadAccountRetentionDisclosure()`,
		`scheduled-delete-enforced`, `恢复流程留存执行正常`, `本机擦除实现可用`, `页面不会用不完整响应推断保留期`,
		`elements.refreshAccountRetention.addEventListener`, `state.accountRetention = null`,
		`previousPolicyID && previousPolicyID !== verified.policyId`, `state.accountErasurePreviews = new Map()`, `renderTeam()`,
	} {
		if !strings.Contains(app, required) {
			t.Errorf("retention behavior missing %q", required)
		}
	}
	for _, required := range []string{
		`maximumSeconds:43200`, `append-only-enforced`, `outside-server-authority`, `account-erasure-is-limited-to-current-server-sqlite`,
		`current-retention-behavior-v3`, `maximum-after-terminal-state`, `scheduled-delete-enforced`, `scheduled-and-erasure-delete-enforced`,
		`X-OpenField-Account-Retention-Recovery-Workflow-Enforced`, `X-OpenField-Account-Retention-Enforcement-State`,
		`X-OpenField-Account-Retention-Erasure-Ready`, `!== "false"`, `policyId:policyID`,
	} {
		if !strings.Contains(module, required) {
			t.Errorf("retention validator missing %q", required)
		}
	}
}
