(() => {
	"use strict";

	const statusKeys = "agentDefaults,configured,issue,schemaVersion";
	const operationKeys = "failureStreak,retryAfterSeconds,state";
	const probeKeys = "agentDefaults,issue,schemaVersion";
	const dataPlaneProbeKeys = "outcome,schemaVersion,stage";
	const probeResponseKeys = "probe,runtimeStatus,schemaVersion";
	const historyResponseKeys = "events,schemaVersion,windows";
	const historyWindowKeys = "dataPlane,days,interface";
	const historyCountsKeys = "failed,passed,samples,suppressed";
	const historyEventKeys = "kind,occurredAt,outcome,stage";
	const monitorResponseKeys = "budgetUsed24h,configured,dailyBudget,events,intervalSeconds,schemaVersion,sloTargetBps,sourceRevision,vantage,windows";
	const monitorWindowKeys = "availabilityBps,conclusive,coverageBps,expectedSlots,failed,hours,passed,pending,reservations,sloState,suppressed";
	const monitorEventKeys = "occurredAt,outcome,stage";
	const agentMonitorResponseKeys = "budgetUsed24h,configured,dailyBudget,eligibleAgents,events,intervalSeconds,schemaVersion,sourceRevision,vantage,windows";
	const agentMonitorWindowKeys = "availabilityBps,conclusive,coverageBps,evidenceState,expectedSlots,failed,hours,passed,pending,reservations,suppressed";
	const viewerMonitorResponseKeys = "budgetUsed24h,configured,dailyBudget,events,intervalSeconds,schemaVersion,sourceRevision,vantage,windows";
	const states = Object.freeze(["closed", "open", "half_open"]);
	const probeOutcomes = Object.freeze(["passed", "rejected", "failed", "suppressed"]);

	function validOperation(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== operationKeys ||
			!states.includes(value.state) || !Number.isSafeInteger(value.failureStreak) || value.failureStreak < 0 || value.failureStreak > 3 ||
			!Number.isSafeInteger(value.retryAfterSeconds) || value.retryAfterSeconds < 0 || value.retryAfterSeconds > 30) return false;
		if (value.state === "closed") return value.failureStreak < 3 && value.retryAfterSeconds === 0;
		if (value.state === "open") return value.failureStreak === 3;
		return value.failureStreak === 3 && value.retryAfterSeconds === 0;
	}

	function validStatus(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== statusKeys ||
			value.schemaVersion !== 1 || typeof value.configured !== "boolean") return false;
		if (!value.configured) {
			return value.agentDefaults?.state === "disabled" && value.agentDefaults.failureStreak === 0 && value.agentDefaults.retryAfterSeconds === 0 &&
				Object.keys(value.agentDefaults).sort().join(",") === operationKeys && value.issue?.state === "disabled" &&
				value.issue.failureStreak === 0 && value.issue.retryAfterSeconds === 0 && Object.keys(value.issue).sort().join(",") === operationKeys;
		}
		return validOperation(value.agentDefaults) && validOperation(value.issue);
	}

	function operationSummary(value) {
		if (value.state === "open") return value.retryAfterSeconds > 0 ? `冷却 ${value.retryAfterSeconds} 秒` : "等待单次探测";
		if (value.state === "half_open") return "正在单次探测";
		return value.failureStreak > 0 ? `观察到 ${value.failureStreak}/3 次连续失败` : "运行保护待命";
	}

	function validProbe(value) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) &&
			Object.keys(value).sort().join(",") === probeKeys && value.schemaVersion === 1 &&
			probeOutcomes.includes(value.agentDefaults) && probeOutcomes.includes(value.issue));
	}

	function validProbeResponse(value) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) &&
			Object.keys(value).sort().join(",") === probeResponseKeys && value.schemaVersion === 1 &&
			validProbe(value.probe) && validStatus(value.runtimeStatus) && value.runtimeStatus.configured === true);
	}

	function validDataPlaneProbe(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== dataPlaneProbeKeys ||
			value.schemaVersion !== 1 || !(typeof value.outcome === "string") || !(typeof value.stage === "string")) return false;
		if (value.outcome === "passed") return value.stage === "complete";
		if (value.outcome === "suppressed") return value.stage === "credentials";
		return value.outcome === "failed" && ["credentials", "allocation", "echo"].includes(value.stage);
	}

	function validDataPlaneProbeResponse(value) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) &&
			Object.keys(value).sort().join(",") === probeResponseKeys && value.schemaVersion === 1 &&
			validDataPlaneProbe(value.probe) && validStatus(value.runtimeStatus) && value.runtimeStatus.configured === true);
	}

	function validHistoryCounts(value) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) &&
			Object.keys(value).sort().join(",") === historyCountsKeys &&
			["samples", "passed", "suppressed", "failed"].every(key => Number.isSafeInteger(value[key]) && value[key] >= 0) &&
			value.samples === value.passed + value.suppressed + value.failed);
	}

	function validHistoryEvent(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== historyEventKeys ||
			!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z$/u.test(value.occurredAt)) return false;
		if (value.kind === "interface") {
			if (value.outcome === "passed") return value.stage === "complete";
			return ["failed", "suppressed"].includes(value.outcome) && ["agent_defaults", "credentials", "multiple"].includes(value.stage);
		}
		if (value.kind === "data_plane") {
			if (value.outcome === "passed") return value.stage === "complete";
			if (value.outcome === "suppressed") return value.stage === "credentials";
			return value.outcome === "failed" && ["credentials", "allocation", "echo"].includes(value.stage);
		}
		return false;
	}

	function validHistoryResponse(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== historyResponseKeys ||
			value.schemaVersion !== 1 || !Array.isArray(value.windows) || value.windows.length !== 2 ||
			!Array.isArray(value.events) || value.events.length > 20) return false;
		for (let index = 0; index < value.windows.length; index += 1) {
			const window = value.windows[index];
			if (!window || typeof window !== "object" || Array.isArray(window) || Object.keys(window).sort().join(",") !== historyWindowKeys ||
				window.days !== [7, 30][index] || !validHistoryCounts(window.interface) || !validHistoryCounts(window.dataPlane)) return false;
		}
		for (let index = 0; index < value.events.length; index += 1) {
			if (!validHistoryEvent(value.events[index]) || (index > 0 && value.events[index].occurredAt > value.events[index - 1].occurredAt)) return false;
		}
		return true;
	}

	function validMonitorEvent(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== monitorEventKeys ||
			!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z$/u.test(value.occurredAt)) return false;
		if (value.outcome === "passed") return value.stage === "complete";
		if (value.outcome === "failed") return ["credentials", "allocation", "echo"].includes(value.stage);
		return value.outcome === "suppressed" && ["credentials", "busy", "interrupted"].includes(value.stage);
	}

	function validMonitorWindow(value, hours, intervalSeconds, dailyBudget, sloTargetBps) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== monitorWindowKeys || value.hours !== hours ||
			!["availabilityBps", "conclusive", "coverageBps", "expectedSlots", "failed", "passed", "pending", "reservations", "suppressed"].every(key =>
				Number.isSafeInteger(value[key]) && value[key] >= 0) || !["insufficient", "meeting", "missing"].includes(value.sloState)) return false;
		const expectedSlots = Math.min(Math.floor(hours * 3600 / intervalSeconds), dailyBudget * Math.ceil(hours / 24));
		if (value.expectedSlots !== expectedSlots || value.conclusive !== value.passed + value.failed ||
			value.reservations !== value.pending + value.passed + value.failed + value.suppressed) return false;
		const availabilityBps = value.conclusive === 0 ? 0 : Math.floor(value.passed * 10000 / value.conclusive);
		const coverageBps = expectedSlots === 0 ? 0 : Math.min(10000, Math.floor((value.conclusive + value.suppressed) * 10000 / expectedSlots));
		if (value.availabilityBps !== availabilityBps || value.coverageBps !== coverageBps) return false;
		const sloState = value.conclusive < 20 || value.coverageBps < 8000 ? "insufficient" : (value.availabilityBps >= sloTargetBps ? "meeting" : "missing");
		return value.sloState === sloState;
	}

	function validMonitorResponse(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== monitorResponseKeys ||
			value.schemaVersion !== 1 || typeof value.configured !== "boolean" || value.vantage !== "server" || !Array.isArray(value.windows) || !Array.isArray(value.events)) return false;
		if (!value.configured) {
			return value.intervalSeconds === 0 && value.dailyBudget === 0 && value.sloTargetBps === 0 && value.sourceRevision === 0 &&
				value.budgetUsed24h === 0 && value.windows.length === 0 && value.events.length === 0;
		}
		if (!Number.isSafeInteger(value.intervalSeconds) || value.intervalSeconds < 300 || value.intervalSeconds > 86400 ||
			!Number.isSafeInteger(value.dailyBudget) || value.dailyBudget < 1 || value.dailyBudget > 288 ||
			!Number.isSafeInteger(value.sloTargetBps) || value.sloTargetBps < 9000 || value.sloTargetBps > 10000 ||
			!Number.isSafeInteger(value.sourceRevision) || value.sourceRevision < 1 ||
			!Number.isSafeInteger(value.budgetUsed24h) || value.budgetUsed24h < 0 || value.windows.length !== 3 || value.events.length > 20) return false;
		for (let index = 0; index < value.windows.length; index += 1) {
			if (!validMonitorWindow(value.windows[index], [24, 168, 720][index], value.intervalSeconds, value.dailyBudget, value.sloTargetBps)) return false;
		}
		for (let index = 0; index < value.events.length; index += 1) {
			if (!validMonitorEvent(value.events[index]) || (index > 0 && value.events[index].occurredAt > value.events[index - 1].occurredAt)) return false;
		}
		return true;
	}

	function validAgentMonitorResponse(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== agentMonitorResponseKeys ||
			value.schemaVersion !== 1 || typeof value.configured !== "boolean" || value.vantage !== "agent" || !Number.isSafeInteger(value.eligibleAgents) ||
			value.eligibleAgents < 0 || !Array.isArray(value.windows) || !Array.isArray(value.events)) return false;
		if (!value.configured) return value.intervalSeconds === 0 && value.dailyBudget === 0 && value.sourceRevision === 0 && value.budgetUsed24h === 0 && value.windows.length === 0 && value.events.length === 0;
		if (!Number.isSafeInteger(value.intervalSeconds) || value.intervalSeconds < 300 || value.intervalSeconds > 86400 ||
			!Number.isSafeInteger(value.dailyBudget) || value.dailyBudget < 1 || value.dailyBudget > 288 || !Number.isSafeInteger(value.sourceRevision) || value.sourceRevision < 1 ||
			!Number.isSafeInteger(value.budgetUsed24h) || value.budgetUsed24h < 0 || value.windows.length !== 3 || value.events.length > 20) return false;
		for (let index = 0; index < value.windows.length; index += 1) {
			const window = value.windows[index], hours = [24, 168, 720][index];
			if (!window || typeof window !== "object" || Array.isArray(window) || Object.keys(window).sort().join(",") !== agentMonitorWindowKeys || window.hours !== hours ||
				!["availabilityBps","conclusive","coverageBps","expectedSlots","failed","passed","pending","reservations","suppressed"].every(key => Number.isSafeInteger(window[key]) && window[key] >= 0) ||
				!["insufficient","available"].includes(window.evidenceState)) return false;
			const expected = Math.min(Math.floor(hours * 3600 / value.intervalSeconds), value.dailyBudget * Math.ceil(hours / 24));
			const conclusive = window.passed + window.failed, availability = conclusive ? Math.floor(window.passed * 10000 / conclusive) : 0;
			const coverage = expected ? Math.min(10000, Math.floor((conclusive + window.suppressed) * 10000 / expected)) : 0;
			if (window.expectedSlots !== expected || window.conclusive !== conclusive || window.reservations !== window.pending + conclusive + window.suppressed ||
				window.availabilityBps !== availability || window.coverageBps !== coverage || window.evidenceState !== (conclusive >= 20 && coverage >= 8000 ? "available" : "insufficient")) return false;
		}
		for (let index = 0; index < value.events.length; index += 1) {
			const event = value.events[index];
			if (!event || typeof event !== "object" || Array.isArray(event) || Object.keys(event).sort().join(",") !== monitorEventKeys || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z$/u.test(event.occurredAt) ||
				(event.outcome === "passed" ? event.stage !== "complete" : event.outcome === "failed" ? !["credentials","allocation","echo"].includes(event.stage) : event.outcome !== "suppressed" || !["credentials","busy","interrupted","local_policy","local_budget","offline","delivery","no_eligible"].includes(event.stage)) ||
				(index > 0 && event.occurredAt > value.events[index - 1].occurredAt)) return false;
		}
		return true;
	}

	function validViewerMonitorResponse(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== viewerMonitorResponseKeys ||
			value.schemaVersion !== 1 || typeof value.configured !== "boolean" || value.vantage !== "viewer" || !Array.isArray(value.windows) || !Array.isArray(value.events)) return false;
		if (!value.configured) return value.intervalSeconds === 0 && value.dailyBudget === 0 && value.sourceRevision === 0 && value.budgetUsed24h === 0 && value.windows.length === 0 && value.events.length === 0;
		if (!Number.isSafeInteger(value.intervalSeconds) || value.intervalSeconds < 300 || value.intervalSeconds > 86400 ||
			!Number.isSafeInteger(value.dailyBudget) || value.dailyBudget < 1 || value.dailyBudget > 288 || !Number.isSafeInteger(value.sourceRevision) || value.sourceRevision < 1 ||
			!Number.isSafeInteger(value.budgetUsed24h) || value.budgetUsed24h < 0 || value.windows.length !== 3 || value.events.length > 20) return false;
		for (let index = 0; index < value.windows.length; index += 1) {
			const window = value.windows[index], hours = [24, 168, 720][index];
			if (!window || typeof window !== "object" || Array.isArray(window) || Object.keys(window).sort().join(",") !== agentMonitorWindowKeys || window.hours !== hours ||
				!["availabilityBps","conclusive","coverageBps","expectedSlots","failed","passed","pending","reservations","suppressed"].every(key => Number.isSafeInteger(window[key]) && window[key] >= 0) ||
				!["insufficient","available"].includes(window.evidenceState)) return false;
			const expected = Math.min(Math.floor(hours * 3600 / value.intervalSeconds), value.dailyBudget * Math.ceil(hours / 24));
			const conclusive = window.passed + window.failed, availability = conclusive ? Math.floor(window.passed * 10000 / conclusive) : 0;
			const coverage = expected ? Math.min(10000, Math.floor((conclusive + window.suppressed) * 10000 / expected)) : 0;
			if (window.expectedSlots !== expected || window.conclusive !== conclusive || window.reservations !== window.pending + conclusive + window.suppressed ||
				window.availabilityBps !== availability || window.coverageBps !== coverage || window.evidenceState !== (conclusive >= 20 && coverage >= 8000 ? "available" : "insufficient")) return false;
		}
		for (let index = 0; index < value.events.length; index += 1) {
			const event = value.events[index];
			if (!event || typeof event !== "object" || Array.isArray(event) || Object.keys(event).sort().join(",") !== monitorEventKeys || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z$/u.test(event.occurredAt) ||
				(event.outcome === "passed" ? event.stage !== "complete" : event.outcome === "failed" ? !["credentials","allocation","echo"].includes(event.stage) : event.outcome !== "suppressed" || !["credentials","unsupported","busy","interrupted","local_policy","visibility","delivery"].includes(event.stage)) ||
				(index > 0 && event.occurredAt > value.events[index - 1].occurredAt)) return false;
		}
		return true;
	}

	function probeOutcomeSummary(outcome) {
		return ({
			passed: "检查通过",
			rejected: "Provider 已响应并拒绝合成请求",
			failed: "不可用或响应无效",
			suppressed: "被运行保护抑制",
		})[outcome];
	}

	function resolve(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== "role,status" ||
			!(["owner", "admin"].includes(input.role)) || !validStatus(input.status)) return null;
		if (!input.status.configured) {
			return Object.freeze({
				mode: "disabled",
				label: "未配置动态 Relay Provider",
				boundary: "静态 ICE 或未配置中继不会产生此运行状态；公开接入清单仍独立表示是否配置中继。",
			});
		}
		const degraded = input.status.agentDefaults.state !== "closed" || input.status.issue.state !== "closed" ||
			input.status.agentDefaults.failureStreak > 0 || input.status.issue.failureStreak > 0;
		return Object.freeze({
			mode: degraded ? "attention" : "ready",
			label: `默认项：${operationSummary(input.status.agentDefaults)}｜短期凭据：${operationSummary(input.status.issue)}`,
			boundary: "这是当前 Server 进程的被动熔断观察，不会主动探测 TURN，也不证明区域可达、会话正在使用或已经自动故障转移。",
		});
	}

	function resolveProbe(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== "response,role" ||
			!(["owner", "admin"].includes(input.role)) || !validProbeResponse(input.response)) return null;
		const probe = input.response.probe;
		const passed = [probe.agentDefaults, probe.issue].every(outcome => outcome === "passed" || outcome === "rejected");
		return Object.freeze({
			mode: passed ? "verified" : "attention",
			label: `默认项：${probeOutcomeSummary(probe.agentDefaults)}｜短期凭据：${probeOutcomeSummary(probe.issue)}`,
			boundary: "这次显式检查会调用 Provider 并可能改变熔断状态；通过只证明接口与短期凭据响应有效，不创建 TURN allocation，也不证明网络、区域或会话可达。",
		});
	}

	function resolveDataPlaneProbe(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== "response,role" ||
			!(["owner", "admin"].includes(input.role)) || !validDataPlaneProbeResponse(input.response)) return null;
		const probe = input.response.probe;
		const label = probe.outcome === "passed" ? "TURN 数据面检查通过" : probe.outcome === "suppressed" ? "凭据路径被运行保护抑制" : ({
			credentials: "短期凭据未就绪",
			allocation: "TURN 分配或 relay-only 建链失败",
			echo: "Relay 数据回显未通过",
		})[probe.stage];
		return Object.freeze({
			mode: probe.outcome === "passed" ? "verified" : "attention",
			label,
			boundary: "这次检查从当前 Server 网络位置创建两个 TURN allocation，以 relay-only DataChannel 回显随机数据；它不代表用户网络、指定区域容量、浏览器兼容或真实远控会话健康。",
		});
	}

	function historyCountLabel(name, counts) {
		return counts.samples === 0 ? `${name}暂无样本` : `${name}${counts.passed}/${counts.samples} 通过`;
	}

	function historyEventLabel(event) {
		const kind = event.kind === "data_plane" ? "TURN 数据面" : "Provider 接口";
		if (event.outcome === "passed") return `${kind} · 通过`;
		if (event.outcome === "suppressed") return `${kind} · 运行保护抑制`;
		const stage = ({agent_defaults: "默认项", credentials: "短期凭据", allocation: "TURN 分配", echo: "数据回显", multiple: "多个阶段"})[event.stage];
		return `${kind} · ${stage}失败`;
	}

	function resolveHistory(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== "response,role" ||
			!(["owner", "admin"].includes(input.role)) || !validHistoryResponse(input.response)) return null;
		const month = input.response.windows[1];
		const samples = month.interface.samples + month.dataPlane.samples;
		const attention = month.interface.failed + month.interface.suppressed + month.dataPlane.failed + month.dataPlane.suppressed > 0;
		const events = input.response.events.map(event => Object.freeze({
			label: historyEventLabel(event),
			time: `${event.occurredAt.slice(0, 16).replace("T", " ")} UTC`,
			mode: event.outcome === "passed" ? "verified" : "attention",
		}));
		return Object.freeze({
			mode: samples === 0 ? "empty" : attention ? "attention" : "verified",
			label: `30 天人工样本：${historyCountLabel("数据面", month.dataPlane)}｜${historyCountLabel("接口", month.interface)}`,
			boundary: "这些是本实例人工触发检查的持久样本，不是定时监控、真实用户会话、区域容量或可用性 SLO；时间按 UTC 分钟显示。",
			events: Object.freeze(events),
		});
	}

	function monitorPercent(bps) {
		return `${(bps / 100).toFixed(2)}%`;
	}

	function resolveMonitor(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== "response,role" ||
			!( ["owner", "admin"].includes(input.role)) || !validMonitorResponse(input.response)) return null;
		if (!input.response.configured) {
			return Object.freeze({
				mode: "disabled", label: "未启用周期健康证据",
				boundary: "周期监控默认关闭；部署者必须同时设置采样间隔、滚动 24 小时预算与 SLO 目标，页面不能替部署配置启用它。",
				windows: Object.freeze([]), events: Object.freeze([]),
			});
		}
		const windowNames = Object.freeze(["24 小时", "7 天", "30 天"]);
		const stateNames = Object.freeze({meeting: "达到 SLO", missing: "未达到 SLO", insufficient: "证据不足"});
		const windows = input.response.windows.map((window, index) => Object.freeze({
			mode: window.sloState === "meeting" ? "verified" : (window.sloState === "missing" ? "attention" : "empty"),
			label: `${windowNames[index]} · ${stateNames[window.sloState]}`,
			detail: `可用率 ${monitorPercent(window.availabilityBps)} · 覆盖率 ${monitorPercent(window.coverageBps)} · ${window.conclusive}/${window.expectedSlots} 个结论/预期槽位${window.suppressed ? ` · ${window.suppressed} 次抑制` : ""}`,
		}));
		const eventLabels = Object.freeze({complete: "通过", credentials: "凭据路径", allocation: "TURN 分配", echo: "数据回显", busy: "共享检查正忙", interrupted: "进程中断"});
		const events = input.response.events.map(event => Object.freeze({
			mode: event.outcome === "passed" ? "verified" : (event.outcome === "failed" ? "attention" : "empty"),
			label: `${event.outcome === "passed" ? "通过" : (event.outcome === "failed" ? "未通过" : "已抑制")} · ${eventLabels[event.stage]}`,
			time: `${event.occurredAt.slice(0, 16).replace("T", " ")} UTC`,
		}));
		const current = input.response.windows[0];
		return Object.freeze({
			mode: current.sloState === "meeting" ? "verified" : (current.sloState === "missing" ? "attention" : "empty"),
			label: `24 小时：${stateNames[current.sloState]} · 可用率 ${monitorPercent(current.availabilityBps)} · 覆盖率 ${monitorPercent(current.coverageBps)}`,
			boundary: `仅代表当前 Server 网络位置与活动 Provider revision ${input.response.sourceRevision}；抑制样本不进入可用率分母，证据不会触发自动切换，也不代表 Viewer、Agent、区域容量或真实会话成功率。`,
			windows: Object.freeze(windows), events: Object.freeze(events),
		});
	}

	function resolveAgentMonitor(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== "response,role" || !( ["owner", "admin"].includes(input.role)) || !validAgentMonitorResponse(input.response)) return null;
		if (!input.response.configured) return Object.freeze({mode:"disabled",label:"未启用 Agent 视角证据",boundary:"部署周期监控未启用；Host 本地同意本身不会启动调度。",windows:Object.freeze([]),events:Object.freeze([])});
		const names=["24 小时","7 天","30 天"], stages={complete:"通过",credentials:"凭据",allocation:"TURN 分配",echo:"数据回显",busy:"Agent 正忙",interrupted:"进程中断",local_policy:"Host 已关闭",local_budget:"本机预算",offline:"Agent 离线",delivery:"投递失败",no_eligible:"没有已同意 Host"};
		const windows=input.response.windows.map((window,index)=>Object.freeze({mode:window.evidenceState==="available"?"verified":"empty",label:`${names[index]} · ${window.evidenceState==="available"?"证据可用":"证据不足"}`,detail:`可用率 ${monitorPercent(window.availabilityBps)} · 覆盖率 ${monitorPercent(window.coverageBps)} · ${window.conclusive}/${window.expectedSlots} 个结论/预期槽位${window.suppressed?` · ${window.suppressed} 次抑制`:""}`}));
		const events=input.response.events.map(event=>Object.freeze({mode:event.outcome==="passed"?"verified":event.outcome==="failed"?"attention":"empty",label:`${event.outcome==="passed"?"通过":event.outcome==="failed"?"未通过":"已抑制"} · ${stages[event.stage]}`,time:`${event.occurredAt.slice(0,16).replace("T"," ")} UTC`}));
		const current=input.response.windows[0];
		return Object.freeze({mode:current.evidenceState==="available"?"verified":"empty",label:`${input.response.eligibleAgents} 台 Host 已同意 · 24 小时覆盖率 ${monitorPercent(current.coverageBps)}`,boundary:`匿名 Agent 网络视角，绑定 Provider revision ${input.response.sourceRevision}；不显示设备列表，不与 Server SLO 混算，也不会自动切换 Provider。`,windows:Object.freeze(windows),events:Object.freeze(events)});
	}

	function resolveViewerMonitor(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== "response,role" || !( ["owner", "admin"].includes(input.role)) || !validViewerMonitorResponse(input.response)) return null;
		if (!input.response.configured) return Object.freeze({mode:"disabled",label:"未启用 Viewer 视角证据",boundary:"部署周期监控未启用；浏览器页面不能替部署者开启 Server 预算。",windows:Object.freeze([]),events:Object.freeze([])});
		const names=["24 小时","7 天","30 天"], stages={complete:"通过",credentials:"凭据",allocation:"TURN 分配",echo:"数据回显",unsupported:"浏览器不支持",busy:"检查正忙",interrupted:"页面中断",local_policy:"本页已关闭",visibility:"页面不可见",delivery:"回执失败"};
		const windows=input.response.windows.map((window,index)=>Object.freeze({mode:window.evidenceState==="available"?"verified":"empty",label:`${names[index]} · ${window.evidenceState==="available"?"证据可用":"证据不足"}`,detail:`可用率 ${monitorPercent(window.availabilityBps)} · 覆盖率 ${monitorPercent(window.coverageBps)} · ${window.conclusive}/${window.expectedSlots} 个结论/预期槽位${window.suppressed?` · ${window.suppressed} 次抑制`:""}`}));
		const events=input.response.events.map(event=>Object.freeze({mode:event.outcome==="passed"?"verified":event.outcome==="failed"?"attention":"empty",label:`${event.outcome==="passed"?"通过":event.outcome==="failed"?"未通过":"已抑制"} · ${stages[event.stage]}`,time:`${event.occurredAt.slice(0,16).replace("T"," ")} UTC`}));
		const current=input.response.windows[0];
		return Object.freeze({mode:current.evidenceState==="available"?"verified":"empty",label:`匿名 Viewer 视角 · 24 小时覆盖率 ${monitorPercent(current.coverageBps)}`,boundary:`仅汇总用户在前台页面明示同意的 Viewer 网络自报告，绑定 Provider revision ${input.response.sourceRevision}；不保存账号/浏览器身份，不与 Server SLO 混算，也不会自动切换 Provider。`,windows:Object.freeze(windows),events:Object.freeze(events)});
	}

	globalThis.OpenFieldRelayRuntimeStatus = Object.freeze({
		resolve, resolveProbe, resolveDataPlaneProbe, resolveHistory, resolveMonitor, resolveAgentMonitor, resolveViewerMonitor, validAgentMonitorResponse, validViewerMonitorResponse, validDataPlaneProbeResponse, validHistoryResponse, validMonitorResponse, validProbeResponse, validStatus,
	});
})();
