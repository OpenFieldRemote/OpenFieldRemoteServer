(() => {
	"use strict";

	const responseKeys = "activeAlert,configured,currentSloState,dailyBudget,intervalSeconds,recent,schemaVersion,sloTargetBps,sourceRevision,vantage";
	const alertKeys = "kind,openedAt,resolution,resolvedAt,status";
	const minutePattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z$/u;

	function exactObject(value, keys) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).sort().join(",") === keys);
	}

	function validAlert(value) {
		if (!exactObject(value, alertKeys) || !["slo_missing", "evidence_insufficient"].includes(value.kind) ||
			!minutePattern.test(value.openedAt) || !["open", "resolved"].includes(value.status) || typeof value.resolution !== "string") return false;
		if (value.status === "open") return value.resolvedAt === null && value.resolution === "";
		return minutePattern.test(value.resolvedAt) && value.resolvedAt >= value.openedAt &&
			["meeting", "superseded", "source_changed"].includes(value.resolution);
	}

	function sameAlert(left, right) {
		return Boolean(left && right && alertKeys.split(",").every(key => left[key] === right[key]));
	}

	function validResponse(value) {
		if (!exactObject(value, responseKeys) || value.schemaVersion !== 1 || typeof value.configured !== "boolean" ||
			value.vantage !== "server" || !Array.isArray(value.recent) || value.recent.length > 20) return false;
		if (!value.configured) {
			return value.intervalSeconds === 0 && value.dailyBudget === 0 && value.sloTargetBps === 0 && value.sourceRevision === 0 &&
				value.currentSloState === "disabled" && value.activeAlert === null && value.recent.length === 0;
		}
		if (!Number.isSafeInteger(value.intervalSeconds) || value.intervalSeconds < 300 || value.intervalSeconds > 86400 ||
			!Number.isSafeInteger(value.dailyBudget) || value.dailyBudget < 1 || value.dailyBudget > 288 ||
			!Number.isSafeInteger(value.sloTargetBps) || value.sloTargetBps < 9000 || value.sloTargetBps > 10000 ||
			!Number.isSafeInteger(value.sourceRevision) || value.sourceRevision < 1 ||
			!["pending", "insufficient", "meeting", "missing"].includes(value.currentSloState)) return false;
		if (value.currentSloState === "pending") return value.activeAlert === null && value.recent.length === 0;
		let openCount = 0;
		for (let index = 0; index < value.recent.length; index += 1) {
			const alert = value.recent[index];
			if (!validAlert(alert) || (index > 0 && alert.openedAt > value.recent[index - 1].openedAt)) return false;
			if (alert.status === "open") openCount += 1;
		}
		if (value.activeAlert === null) {
			if (openCount !== 0 || value.currentSloState === "missing") return false;
		} else {
			if (!validAlert(value.activeAlert) || value.activeAlert.status !== "open" || openCount !== 1 ||
				!value.recent.some(alert => sameAlert(alert, value.activeAlert))) return false;
			if (value.currentSloState === "missing" && value.activeAlert.kind !== "slo_missing") return false;
			if (value.currentSloState === "insufficient" && value.activeAlert.kind !== "evidence_insufficient") return false;
			if (value.currentSloState === "meeting") return false;
		}
		return true;
	}

	function alertLabel(alert) {
		const kind = alert.kind === "slo_missing" ? "24 小时 SLO 未达到" : "24 小时证据不足";
		if (alert.status === "open") return kind;
		const resolution = ({meeting: "恢复到达标", superseded: "由另一状态替代", source_changed: "来源或采样计划已变化"})[alert.resolution];
		return `${kind} · ${resolution}`;
	}

	function resolve(input) {
		if (!exactObject(input, "response,role") || !["owner", "admin"].includes(input.role) || !validResponse(input.response)) return null;
		const response = input.response;
		if (!response.configured) {
			return Object.freeze({mode: "disabled", label: "未启用周期告警", boundary: "周期监控默认关闭；页面不能替部署配置启用采样、阈值或告警。", events: Object.freeze([])});
		}
		if (response.currentSloState === "pending") {
			return Object.freeze({mode: "empty", label: "等待第一个周期 baseline", boundary: "第一次完整调度间隔结束后由 Server 建立 baseline；刷新页面不会触发采样或状态转换。", events: Object.freeze([])});
		}
		const labels = Object.freeze({meeting: "当前正常 · 24 小时达到 SLO", missing: "告警中 · 24 小时未达到 SLO", insufficient: response.activeAlert ? "告警中 · 24 小时证据不足" : "baseline · 24 小时证据不足"});
		const events = response.recent.map(alert => Object.freeze({
			mode: alert.status === "open" ? "attention" : (alert.resolution === "meeting" ? "verified" : "empty"),
			label: alertLabel(alert),
			time: `${(alert.resolvedAt || alert.openedAt).slice(0, 16).replace("T", " ")} UTC`,
		}));
		return Object.freeze({
			mode: response.activeAlert ? "attention" : (response.currentSloState === "meeting" ? "verified" : "empty"),
			label: labels[response.currentSloState],
			boundary: `只记录当前 Server 网络位置、Provider revision ${response.sourceRevision} 与精确采样计划的 24 小时状态转换；解决不证明根因修复，告警不会自动切换 Provider，也不会作为安全授权输入。`,
			events: Object.freeze(events),
		});
	}

	globalThis.OpenFieldRelayMonitorAlerts = Object.freeze({resolve, validResponse});
})();
