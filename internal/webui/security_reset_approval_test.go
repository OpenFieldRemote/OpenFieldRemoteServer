package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestSecurityResetApprovalBrowserContract(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	stylePayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="team-security-reset-approval-list"`, "准备阶段不锁账号、不撤会话、不删除 OIDC，也不创建 bearer",
		"双账号批准后的安全重置链接仅显示这一次", "两个不同账号各自使用 TOTP 或 Passkey 单次强确认",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("security reset approval markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`fetch("/api/v1/team/security-reset-approvals", { cache: "no-store" })`,
		`/security-reset-approvals/${encodeURIComponent(approvalID)}/approve`,
		`/security-reset-approvals/${encodeURIComponent(approvalID)}/cancel`,
		`payload.accountLocked !== false || payload.secretCreated !== false`,
		`payload.strongAuthenticationConsumed !== true`,
		`approval.preparedBy === state.config?.principal?.userId`,
		`approval.role !== "owner" || currentRole() === "admin"`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("security reset approval behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{".team-security-reset-approvals", ".team-security-reset-approval-row", "min-height: 44px"} {
		if !strings.Contains(styles, contract) {
			t.Errorf("security reset approval style is missing %q", contract)
		}
	}

	start := strings.Index(app, "\tfunction validManagementText(")
	if start < 0 {
		t.Fatal("cannot isolate security reset approval validators")
	}
	end := strings.Index(app[start:], "\n\tfunction validInvitationAccess(")
	if end < 0 {
		t.Fatal("cannot isolate security reset approval validators")
	}
	validator := app[start : start+end]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the security reset approval browser contract")
	}
	script := validator + `
function check(condition, message) { if (!condition) throw new Error(message); }
const pending = {
  id: "reset-approval-0123456789abcdef", userId: "user-reset-target", username: "reset.target", displayName: "Reset Target",
	role: "member", status: "pending", resetLifetimeSeconds: 3600, preparedBy: "owner", preparedAuthenticationMethod: "passkey",
  preparedAt: "2026-07-26T12:00:00Z", expiresAt: "2026-07-26T12:15:00Z",
};
check(validSecurityResetApproval(pending, "pending"), "valid pending approval was rejected");
check(validSecurityResetApprovalList({ approvals: [pending], maxApprovals: 64, approvalLifetimeSeconds: 900 }), "valid list was rejected");
check(!validSecurityResetApproval({ ...pending, unknown: true }, "pending"), "unknown approval field was accepted");
check(!validSecurityResetApproval({ ...pending, expiresAt: pending.preparedAt }, "pending"), "non-positive approval lifetime was accepted");
check(!validSecurityResetApproval({ ...pending, approvedBy: "user-admin" }, "pending"), "pending approval carried an approver");
check(!validSecurityResetApproval({ ...pending, preparedAuthenticationMethod: "password" }, "pending"), "weak preparation evidence was accepted");
const issued = { ...pending, status: "issued", approvedBy: "user-admin", approvedAuthenticationMethod: "totp", approvedAt: "2026-07-26T12:05:00Z", resetId: "reset-0123456789abcdef" };
check(validSecurityResetApproval(issued, "issued"), "valid issued approval was rejected");
check(!validSecurityResetApproval({ ...issued, approvedBy: "owner" }, "issued"), "self approval was accepted");
check(!validSecurityResetApproval({ ...issued, approvedAuthenticationMethod: "oidc" }, "issued"), "weak approval evidence was accepted");
check(validIssuedAccountSecurityReset({
  id: issued.resetId, userId: issued.userId, username: issued.username, displayName: issued.displayName, role: issued.role,
  createdAt: issued.approvedAt, expiresAt: "2026-07-26T13:05:00Z", createdBy: issued.preparedBy,
}, issued), "valid issued reset was rejected");
check(!validSecurityResetApprovalList({ approvals: [pending], maxApprovals: 64, approvalLifetimeSeconds: 900, secret: "leak" }), "unknown list field was accepted");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("security reset approval browser contract failed: %v\n%s", err, output)
	}
}
