(() => {
	"use strict";

	const responseKeys = "configured,dead,delivered,endpointReady,lastOutcome,lastSuccessAt,mode,nextAttemptAt,pending,schemaVersion,state";
	const minutePattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z$/u;
	const modes = Object.freeze(["privacy-minimum-relay-operations-https-webhook", "privacy-minimum-provider-sidecar"]);

	function exactObject(value, keys) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).sort().join(",") === keys);
	}

	function validTime(value) {
		return value === null || typeof value === "string" && minutePattern.test(value) && !Number.isNaN(Date.parse(value));
	}

	function validCount(value) {
		return Number.isSafeInteger(value) && value >= 0;
	}

	function validResponse(value) {
		if (!exactObject(value, responseKeys) || value.schemaVersion !== 1 || typeof value.configured !== "boolean" ||
			typeof value.endpointReady !== "boolean" || !validCount(value.pending) || !validCount(value.delivered) || !validCount(value.dead) ||
			!validTime(value.lastSuccessAt) || !validTime(value.nextAttemptAt) ||
			!["idle", "pending", "retrying", "delivered", "dead"].includes(value.lastOutcome)) return false;
		if (!value.configured) {
			return value.mode === "" && value.state === "disabled" && !value.endpointReady && value.pending === 0 && value.delivered === 0 && value.dead === 0 &&
				value.lastSuccessAt === null && value.nextAttemptAt === null && value.lastOutcome === "idle";
		}
		if (!modes.includes(value.mode)) return false;
		if (!value.endpointReady) {
			return value.state === "starting" && value.pending === 0 && value.delivered === 0 && value.dead === 0 &&
				value.lastSuccessAt === null && value.nextAttemptAt === null && value.lastOutcome === "idle";
		}
		if (!['ready', 'pending', 'retrying', 'dead'].includes(value.state) ||
			(value.delivered === 0) !== (value.lastSuccessAt === null) || (value.pending === 0) !== (value.nextAttemptAt === null)) return false;
		if (value.dead > 0) return value.state === "dead";
		if (value.lastOutcome === "retrying") return value.state === "retrying" && value.pending > 0;
		if (value.pending > 0) return value.state === "pending";
		return value.state === "ready" && value.nextAttemptAt === null;
	}

	function resolve(input) {
		if (!exactObject(input, "response,role") || !["owner", "admin"].includes(input.role) || !validResponse(input.response)) return null;
		const response = input.response;
		if (!response.configured) return Object.freeze({
			mode: "disabled", label: "未配置外部运维通知", detail: "默认关闭",
			boundary: "只有部署运维者能配置 HTTPS 或签名 sidecar；页面不能添加接收方、测试投递、重放、确认或静音告警。",
		});
		if (!response.endpointReady) return Object.freeze({
			mode: "empty", label: "外部运维通知正在初始化", detail: "尚未建立持久端点状态",
			boundary: "初始化只从当前事件 head 开始，不回放配置前历史；页面不会创建投递或读取接收方地址。",
		});
		const sidecar = response.mode === "privacy-minimum-provider-sidecar";
		const transport = sidecar ? "签名 Provider sidecar" : "认证 HTTPS Webhook";
		const labels = Object.freeze({
			ready: "外部运维通知已就绪", pending: `等待投递 ${response.pending} 条`,
			retrying: `投递失败 · ${response.pending} 条持久重试`, dead: `存在 ${response.dead} 条死信`,
		});
		const latest = response.lastSuccessAt ? `${response.lastSuccessAt.slice(0, 16).replace("T", " ")} UTC 最近接受` : "尚无接受回执";
		return Object.freeze({
			mode: response.state === "dead" || response.state === "retrying" ? "attention" : response.state === "ready" ? "verified" : "empty",
			label: labels[response.state],
			detail: `${transport} · ${latest} · 已交付 ${response.delivered} / 死信 ${response.dead}`,
			boundary: "只投递 Relay SLO 固定状态转换及端点专属假名；不发送 Provider 地址、账号、设备、会话、IP、凭据或错误正文。接受不等于有人阅读、告警确认、根因修复或自动切换 Provider。",
		});
	}

	globalThis.OpenFieldRelayOperationsNotifications = Object.freeze({resolve, validResponse});
})();
