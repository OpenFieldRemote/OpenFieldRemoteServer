(() => {
	"use strict";

	const inputKeys = "agent,role,server,viewer";
	const outputKeys = "boundary,label,mode,rows";
	const rowKeys = "detail,label,mode,vantage";
	const roles = Object.freeze(["owner", "admin"]);

	function exactKeys(value, keys) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).sort().join(",") === keys);
	}

	function percent(bps) {
		return `${(bps / 100).toFixed(2)}%`;
	}

	function row(vantage, label, mode, detail) {
		const value = {vantage, label, mode, detail};
		if (!exactKeys(value, rowKeys)) return null;
		return Object.freeze(value);
	}

	function disabledRow(vantage, label) {
		return row(vantage, label, "disabled", "未启用独立周期证据；不能从其他视角代推。");
	}

	function serverRow(response) {
		if (!response.configured) return disabledRow("server", "Server 网络");
		const window = response.windows[0];
		const state = ({meeting: "达到自身 SLO", missing: "未达到自身 SLO", insufficient: "证据不足"})[window.sloState];
		const mode = window.sloState === "meeting" ? "verified" : window.sloState === "missing" ? "attention" : "empty";
		return row("server", "Server 网络", mode,
			`revision ${response.sourceRevision} · 24h ${state} · 可用率 ${percent(window.availabilityBps)} · 覆盖率 ${percent(window.coverageBps)} · ${window.conclusive}/${window.expectedSlots} 个结论/预期槽位`);
	}

	function participantRow(vantage, label, response) {
		if (!response.configured) return disabledRow(vantage, label);
		const window = response.windows[0];
		return row(vantage, label, window.evidenceState === "available" ? "verified" : "empty",
			`revision ${response.sourceRevision} · 24h ${window.evidenceState === "available" ? "证据可用" : "证据不足"} · 可用率 ${percent(window.availabilityBps)} · 覆盖率 ${percent(window.coverageBps)} · ${window.conclusive}/${window.expectedSlots} 个结论/预期槽位`);
	}

	function resolve(input) {
		const runtime = globalThis.OpenFieldRelayRuntimeStatus;
		if (!exactKeys(input, inputKeys) || !roles.includes(input.role) || !runtime ||
			typeof runtime.validMonitorResponse !== "function" || typeof runtime.validAgentMonitorResponse !== "function" ||
			typeof runtime.validViewerMonitorResponse !== "function" || !runtime.validMonitorResponse(input.server) ||
			!runtime.validAgentMonitorResponse(input.agent) || !runtime.validViewerMonitorResponse(input.viewer)) return null;

		const rows = Object.freeze([
			serverRow(input.server),
			participantRow("agent", "Agent 网络", input.agent),
			participantRow("viewer", "Viewer 网络", input.viewer),
		]);
		if (rows.some(value => value === null)) return null;
		const configured = [input.server, input.agent, input.viewer].filter(value => value.configured).length;
		let output;
		if (configured !== 3) {
			output = {
				mode: "disabled",
				label: `三视角证据尚未齐备 · ${configured}/3 已启用`,
				boundary: "未启用不是失败样本；页面不会用已启用的视角替代缺失视角，也不会据此建议或执行 Provider 切换。",
				rows,
			};
		} else {
			const revisions = [input.server.sourceRevision, input.agent.sourceRevision, input.viewer.sourceRevision];
			if (new Set(revisions).size !== 1) {
				output = {
					mode: "empty",
					label: `来源修订未对齐 · Server ${revisions[0]} / Agent ${revisions[1]} / Viewer ${revisions[2]}`,
					boundary: "不同 Provider revision 的历史不能合并或横向判断；等待各视角在同一活动来源形成足够证据，当前页面不会触发补样或切换。",
					rows,
				};
			} else {
				const serverState = input.server.windows[0].sloState;
				const available = (serverState === "insufficient" ? 0 : 1) +
					(input.agent.windows[0].evidenceState === "available" ? 1 : 0) +
					(input.viewer.windows[0].evidenceState === "available" ? 1 : 0);
				if (available !== 3) {
					output = {
						mode: "empty",
						label: `同一来源 revision ${revisions[0]} · ${available}/3 视角证据可判断`,
						boundary: "任一视角证据不足时不生成综合成功、失败或可用率；三个窗口继续保持各自调度、预算、样本与分母。",
						rows,
					};
				} else {
					output = {
						mode: serverState === "missing" ? "attention" : "verified",
						label: `同一来源 revision ${revisions[0]} · 三视角证据均可核对${serverState === "missing" ? " · Server 未达到自身 SLO" : ""}`,
						boundary: "三类可用率来自不同观察点、调度、预算与参与集合，不共用分母、不取平均，也不产生新的 SLO、告警、根因结论、Provider 建议或自动故障转移。",
						rows,
					};
				}
			}
		}
		if (!exactKeys(output, outputKeys)) return null;
		return Object.freeze(output);
	}

	globalThis.OpenFieldRelayEvidenceMatrix = Object.freeze({resolve});
})();
