(() => {
	"use strict";

	const managed = Object.freeze({
		mode: "managed-self-hosted",
		label: "自托管实例",
		preview: "当前部署方 · 无内置计费 · 无中心云盘",
		service: "账号服务由当前部署方运营",
		files: "文件只在获批会话中端到端传输；不进入中心云盘",
		billing: "无内置积分、充值或消费账本",
		residency: "账号与审计在实例；Host 设置、信任和文件留在端点",
		boundary: "这不是零成本承诺；部署方仍负责基础设施、备份、保留期限与合规。",
	});
	const development = Object.freeze({
		mode: "server-development",
		label: "开发实例",
		preview: "开发 Server · 无持久账号 · 无中心云盘",
		service: "当前 Server 进程提供开发控制面；没有持久账号服务",
		files: "文件只在获批会话中端到端传输；不进入中心云盘",
		billing: "无内置积分、充值或消费账本",
		residency: "审计在开发实例；Host 设置、信任和文件仍留在端点",
		boundary: "开发 Server 不等于生产部署，也不免除实例与端点保护责任。",
	});
	const localDirect = Object.freeze({
		mode: "local-direct",
		label: "本机直连",
		preview: "Agent 本机网关 · 无账号服务 · 无中心云盘",
		service: "本机 Agent 网关由当前操作系统用户运行；不提供账号登录",
		files: "文件只在获批会话中端到端传输；不进入中心云盘",
		billing: "无内置积分、充值或消费账本",
		residency: "安全记录、Host 设置、信任和文件都留在端点",
		boundary: "本机直连仍要求独立 Agent pin、Host 授权和当前 SessionGrant。",
	});
	const signedOut = Object.freeze({
		mode: "signed-out",
		label: "未登录",
		preview: "登录后显示 · 不预读文件内容",
		service: "登录后显示当前部署边界",
		files: "账号入口不会预读文件内容",
		billing: "无内置积分、充值或消费账本",
		residency: "未登录时不推断实例数据边界",
		boundary: "服务端仍独立执行认证、授权和数据访问检查。",
	});

	function frozenCopy(record, integrations) {
		return Object.freeze({
			mode: record.mode,
			label: record.label,
			preview: record.preview,
			service: record.service,
			files: record.files,
			billing: record.billing,
			residency: record.residency,
			integrations,
			boundary: record.boundary,
		});
	}

	const manifestKeys = "accountRecords,auditRecords,billing,centralFileStorage,hostSettings,mode,operator,remoteFileContent,schemaVersion,trustRecords";

	function validManifest(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== manifestKeys || value.schemaVersion !== 1 ||
			value.billing !== "not-provided" || value.centralFileStorage !== "not-provided" || value.hostSettings !== "endpoint-local" ||
			value.trustRecords !== "endpoint-local" || value.remoteFileContent !== "endpoint-session-only") return false;
		if (value.mode === "managed-self-hosted") return value.operator === "deployment-operator" && value.accountRecords === "instance-database" && value.auditRecords === "instance-database";
		if (value.mode === "server-development") return value.operator === "development-process-owner" && value.accountRecords === "not-persistent" && value.auditRecords === "instance-database";
		if (value.mode === "local-direct") return value.operator === "local-os-user" && value.accountRecords === "not-persistent" && value.auditRecords === "endpoint-local";
		return false;
	}

	const integrationKeys = "ice,oidc,operationsNotifications,schemaVersion,securityNotifications";

	function validIntegrationManifest(value) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) &&
			Object.keys(value).sort().join(",") === integrationKeys && value.schemaVersion === 1 &&
			typeof value.oidc === "boolean" && typeof value.ice === "boolean" && typeof value.securityNotifications === "boolean" &&
			typeof value.operationsNotifications === "boolean");
	}

	function integrationSummary(value) {
		const labels = [];
		if (value.oidc) labels.push("OIDC 身份");
		if (value.ice) labels.push("STUN/TURN 中继");
		if (value.securityNotifications) labels.push("安全通知");
		if (value.operationsNotifications) labels.push("Relay 运维通知");
		return labels.length ? `已配置：${labels.join("、")}` : "未配置可选外部接入";
	}

	function resolve(input) {
		if (!input || typeof input !== "object" || Array.isArray(input)) return null;
		if (Object.keys(input).sort().join(",") !== "authenticated,authenticationRequired,integrations,manifest") return null;
		if (typeof input.authenticated !== "boolean" || typeof input.authenticationRequired !== "boolean" ||
			!validManifest(input.manifest) || !validIntegrationManifest(input.integrations)) return null;
		const integrations = integrationSummary(input.integrations);
		if (input.manifest.mode === "managed-self-hosted") {
			if (!input.authenticationRequired) return null;
			return frozenCopy(input.authenticated ? managed : signedOut, integrations);
		}
		if (input.authenticationRequired || !input.authenticated) return null;
		return frozenCopy(input.manifest.mode === "server-development" ? development : localDirect, integrations);
	}

	globalThis.OpenFieldAccountServiceBoundary = Object.freeze({ resolve, validManifest, validIntegrationManifest });
})();
