package webui

import (
	"strings"
	"testing"
)

func TestAccountErasureWorkflowIsDiscoverableTwoActorAndFailClosed(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	stylesPayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	index, app, styles := string(indexPayload), string(appPayload), string(stylesPayload)
	for _, contract := range []string{
		`“评估擦除影响”只读取一致性计数并生成状态摘要，不会立即更改数据`,
		`第二个不同管理账号再次强确认`, `只覆盖当前 Server SQLite`,
		`id="team-erasure-receipt-select"`, `id="download-team-erasure-receipt"`, `下载签名回执`,
		`id="team-erasure-follow-up-status"`, `正在读取外部跟进能力`,
		`id="team-erasure-follow-up-ledger-note"`, `owner-private 外部证据文件的摘要`, `错误结案只能追加纠错`, `当前有效声明`, `原始与纠错账本`, `双角色迁移链`, `带外 exact chain SHA-256`, `独立 2-of-N 审批`, `证据 key 不相交`, `旧 policy quorum 授权`, `新 policy quorum 接受`, `明确生效 revision`, `紧急 policy 轮换还需要第三套独立 authority quorum`, `旧 routine、旧 authority、新 authority 三 quorum`, `独立链摘要`, `指定 policy revision 轮换`, `exact 治理目标`, `专用 verifier-key 采用回执`, `所有预期 key`, `主机持续在线`, `不同审批 key 不等于不同自然人`, `可信吊销时间`,
		`分别生成完整分页 Ed25519 签名目录`, `离线组合工具`, `自动验证 base 绑定、引用和时间`, `它仍不是外部删除真实性`, `可信时间证明`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account erasure preview markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`accountErasurePreviews: new Map()`, `accountErasurePreviewStatus: new Map()`, `accountErasureApprovals: []`,
		`function validAccountErasurePreview(item)`, `item.version !== 2`, `typeof item.executionAvailable !== "boolean"`,
		`/^sha256-[A-Za-z0-9_-]{43}$/u.test(item.stateToken)`,
		`item.retentionPolicyId !== state.accountRetention?.policyId`, `item.retentionDisclosureVersion !== 3`,
		`typeof item.retentionEnforcementReady !== "boolean"`, `expectedBlockers.push("recovery-workflow-retention-not-configured")`,
		`function accountErasurePreviewMatchesUser(preview, user)`,
		`data-preview-account-erasure=`, `评估擦除影响`,
		`async function previewAccountErasure(userID)`, `/erasure-preview`,
		`async function prepareAccountErasure(userID)`, `/erasure-approval`, `async function applyAccountErasure(approvalID)`,
		`data-apply-account-erasure=`, `强确认并执行擦除`, `async function cancelAccountErasure(approvalID)`,
		`expectedSecurityResetRequired: current.securityResetRequired`, `expectedUpdatedAt: current.updatedAt`,
		`if (!accountWorkspaceReadIsCurrent(read)) return`, `!validAccountErasurePreview(payload.preview)) throw invalidManagementResponse("team_user_erasure_preview")`,
		`恢复流程留存已执行`, `本机 Server 擦除合同已就绪`, `仅覆盖当前 Server SQLite`,
		`async function loadAccountErasureReceipts(silent = false)`, `/api/v1/account-erasure-receipts`,
		`async function downloadAccountErasureReceipt()`, `validator.verifyAccountErasureReceipt`,
		`state.auditReceiptTrustKeys.has(state.accountErasureReceiptSigningKeyID)`,
		`页面拒绝采用结构、摘要、审批绑定或响应头不一致的回执`,
		`const erasureNotification = state.config?.securityNotifications`, `隐私最小安全通知的至少一次队列`,
		`接收端 2xx 只表示已收件`, `当前 Server 不会自动通知`, `部署者必须手工跟进`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account erasure preview behavior is missing %q", contract)
		}
	}
	for _, forbidden := range []string{
		`/erasure-execute`, `/account-delete`, `data-execute-account-erasure`,
	} {
		if strings.Contains(index, forbidden) || strings.Contains(app, forbidden) {
			t.Errorf("account erasure preview exposes premature execution %q", forbidden)
		}
	}
	for _, contract := range []string{`.account-erasure-preview {`, `.account-erasure-preview-status {`} {
		if !strings.Contains(styles, contract) {
			t.Errorf("account erasure preview style is missing %q", contract)
		}
	}
}
