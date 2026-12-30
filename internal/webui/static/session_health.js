(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	else root.OpenFieldSessionHealth = Object.freeze(api);
}(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const inputKeys = Object.freeze([
		"ready", "rttMs", "networkFeedback", "networkPressureLevel", "senderTransportFeedback",
		"senderTransportPressureLevel", "senderTransportRttMs", "senderBufferedBytes", "pressureLevel", "pressureReason", "codecFallbackReason",
		"rtpVideoReady", "rtpVideoPressureLevel", "rtpVideoPressureReason",
		"browserPipelineReady", "browserPipelinePressureLevel", "browserPipelineReason",
	]);
	const pressureReasons = Object.freeze([
		"", "configured", "viewer_preference", "host_resource_guard", "encoder_pressure",
		"delivery_backpressure", "network_congestion", "sender_transport_pressure",
	]);
	const fallbackReasons = Object.freeze([
		"", "unsupported", "encoder_unavailable", "host_policy", "decoder_unavailable", "decoder_backpressure",
		"decoder_timeout", "decoder_rejected", "codec_negotiation_failed",
	]);
	const browserPipelineReasons = Object.freeze(["", "decode", "draw"]);
	const rtpVideoPressureReasons = Object.freeze(["", "network", "decode", "playout"]);
	const hostPressureReasons = Object.freeze(["host_resource_guard", "encoder_pressure"]);

	function exactKeys(value, expected) {
		if (!value || Object.getPrototypeOf(value) !== Object.prototype) return false;
		const actual = Object.keys(value).sort();
		const wanted = [...expected].sort();
		return actual.length === wanted.length && actual.every((key, index) => key === wanted[index]);
	}

	function safeInteger(value, minimum, maximum) {
		return Number.isSafeInteger(value) && value >= minimum && value <= maximum;
	}

	function healthError(code, message) {
		const error = new Error(message);
		error.code = code;
		return error;
	}

	function validate(input) {
		if (!exactKeys(input, inputKeys)) throw healthError("invalid_input", "会话健康输入字段无效");
		if (typeof input.ready !== "boolean" || (input.rttMs !== null && !safeInteger(input.rttMs, 0, 60000)) ||
			typeof input.networkFeedback !== "boolean" || !safeInteger(input.networkPressureLevel, 0, 3) ||
			typeof input.senderTransportFeedback !== "boolean" || !safeInteger(input.senderTransportPressureLevel, 0, 3) ||
			!safeInteger(input.senderTransportRttMs, 0, 60000) || !safeInteger(input.senderBufferedBytes, 0, 1073741824) ||
			(input.pressureLevel !== null && !safeInteger(input.pressureLevel, 0, 3)) ||
			!pressureReasons.includes(input.pressureReason) || !fallbackReasons.includes(input.codecFallbackReason) ||
			typeof input.rtpVideoReady !== "boolean" || !safeInteger(input.rtpVideoPressureLevel, 0, 3) ||
			!rtpVideoPressureReasons.includes(input.rtpVideoPressureReason) ||
			typeof input.browserPipelineReady !== "boolean" || !safeInteger(input.browserPipelinePressureLevel, 0, 3) ||
			!browserPipelineReasons.includes(input.browserPipelineReason)) {
			throw healthError("invalid_value", "会话健康输入值无效");
		}
		if ((!input.networkFeedback && input.networkPressureLevel !== 0) ||
			(!input.senderTransportFeedback && (input.senderTransportPressureLevel !== 0 || input.senderTransportRttMs !== 0 || input.senderBufferedBytes !== 0)) ||
			((input.pressureLevel === null) !== (input.pressureReason === "")) ||
			(input.pressureLevel !== null && (input.networkPressureLevel > input.pressureLevel || input.senderTransportPressureLevel > input.pressureLevel)) ||
			(!input.rtpVideoReady && (input.rtpVideoPressureLevel !== 0 || input.rtpVideoPressureReason !== "")) ||
			(input.rtpVideoReady && ((input.rtpVideoPressureLevel === 0) !== (input.rtpVideoPressureReason === ""))) ||
			(!input.browserPipelineReady && (input.browserPipelinePressureLevel !== 0 || input.browserPipelineReason !== "")) ||
			(input.browserPipelineReady && ((input.browserPipelinePressureLevel === 0) !== (input.browserPipelineReason === "")))) {
			throw healthError("invalid_feedback", "已停用的会话健康反馈包含观测值");
		}
	}

	function freezeResult(status, title, summary, evidence, action) {
		return Object.freeze({ status, title, summary, evidence: Object.freeze(evidence), action });
	}

	function maximumRTT(input) {
		const values = [];
		if (input.rttMs !== null) values.push(input.rttMs);
		if (input.senderTransportFeedback) values.push(input.senderTransportRttMs);
		return values.length ? Math.max(...values) : null;
	}

	function pressureEvidence(input, rtt) {
		const evidence = [];
		if (input.pressureLevel !== null && input.pressureLevel > 0) evidence.push(`资源策略压力 ${input.pressureLevel}/3`);
		if (input.networkFeedback) evidence.push(`接收压力 ${input.networkPressureLevel}/3`);
		if (input.senderTransportFeedback) evidence.push(`发送压力 ${input.senderTransportPressureLevel}/3`);
		if (input.senderTransportFeedback && input.senderBufferedBytes > 0) evidence.push(`发送队列 ${Math.ceil(input.senderBufferedBytes / 1024)} KiB`);
		if (rtt !== null) evidence.push(`往返 ${rtt} ms`);
		if (input.rtpVideoReady) evidence.push(`RTP 视频压力 ${input.rtpVideoPressureLevel}/3`);
		if (input.browserPipelineReady) evidence.push(`浏览器处理压力 ${input.browserPipelinePressureLevel}/3`);
		return evidence.slice(0, 3);
	}

	function browserPressureEvidence(input, evidence) {
		return [`浏览器处理压力 ${input.browserPipelinePressureLevel}/3`, ...evidence.filter(item => !item.startsWith("浏览器处理压力 "))].slice(0, 3);
	}

	function rtpPressureEvidence(input, evidence) {
		return [`RTP 视频压力 ${input.rtpVideoPressureLevel}/3`, ...evidence.filter(item => !item.startsWith("RTP 视频压力 "))].slice(0, 3);
	}

	function evaluate(input) {
		validate(input);
		if (!input.ready) return freezeResult("waiting", "等待安全画面", "建立已认证画面后，才会在本页解释当前传输与资源样本。", [], "none");

		const rtt = maximumRTT(input);
		const overallPressure = input.pressureLevel || 0;
		const transportPressure = Math.max(input.networkPressureLevel, input.senderTransportPressureLevel);
		const hostPressure = hostPressureReasons.includes(input.pressureReason);
		const evidence = pressureEvidence(input, rtt);
		if (hostPressure && overallPressure >= 1) {
			return freezeResult("degraded", "主机画面处理受压", "主机资源或编码器正在主动收紧画面；先查看性能凭据，再决定是否调整设置。", evidence, "performance");
		}
		if (transportPressure >= 2 || overallPressure >= 2) {
			return freezeResult("degraded", "网络交付明显受压", "当前接收或发送侧已进入较高压力；可以降低本次会话画面需求后继续观察。", evidence, "display");
		}
		if (input.rtpVideoReady && input.rtpVideoPressureLevel >= 2) {
			if (input.rtpVideoPressureReason === "network") {
				return freezeResult("degraded", "RTP 视频接收明显受压", "浏览器报告标准视频轨存在持续丢包或抖动压力；可以降低本次会话画面需求后继续观察。", rtpPressureEvidence(input, evidence), "display");
			}
			const summary = input.rtpVideoPressureReason === "decode"
				? "浏览器报告标准视频轨的聚合解码时间持续占用较多帧预算；可采集短时凭据并检查本机负载。"
				: "浏览器报告标准视频轨的丢帧或抖动缓冲持续受压；可采集短时凭据并检查本机播放负载。";
			return freezeResult("degraded", "浏览器 RTP 播放受压", summary, rtpPressureEvidence(input, evidence), "performance");
		}
		if (input.browserPipelineReady && input.browserPipelinePressureLevel >= 2) {
			const summary = input.browserPipelineReason === "decode"
				? "当前浏览器的本地解码持续占用较多帧预算；可采集短时凭据并检查本机负载。"
				: "当前浏览器的 Canvas 提交持续占用较多帧预算；可采集短时凭据并检查页面或图形负载。";
			return freezeResult("degraded", "浏览器画面处理受压", summary, browserPressureEvidence(input, evidence), "performance");
		}
		if (rtt !== null && rtt >= 250) {
			return freezeResult("degraded", "当前交互延迟较高", "观测到的往返时间已达到高延迟阈值；可先降低本次会话画面需求，避免把单次观测当成带宽测速。", evidence, "display");
		}
		if (overallPressure === 1 || transportPressure === 1) {
			const action = hostPressure ? "performance" : "display";
			return freezeResult("notice", hostPressure ? "主机画面处理有压力" : "网络交付有轻度压力",
				hostPressure ? "当前主机资源或编码器已开始收紧画面；建议采集短时凭据后再判断。" : "当前发送或接收侧已开始收紧画面；继续观察，必要时只调整本次会话。",
				evidence, action);
		}
		if (input.rtpVideoReady && input.rtpVideoPressureLevel === 1) {
			const network = input.rtpVideoPressureReason === "network";
			return freezeResult("notice", network ? "RTP 视频接收有轻度压力" : "浏览器 RTP 播放有轻度压力",
				network ? "浏览器报告标准视频轨的丢包或抖动已达到提醒阈值；建议继续观察本次会话。" : "浏览器报告标准视频轨的解码、丢帧或缓冲已达到提醒阈值；建议继续观察本机播放负载。",
				rtpPressureEvidence(input, evidence), network ? "display" : "performance");
		}
		if (input.browserPipelineReady && input.browserPipelinePressureLevel === 1) {
			const summary = input.browserPipelineReason === "decode"
				? "本地解码已开始占用较多帧预算；建议继续观察，必要时采集短时凭据。"
				: "Canvas 提交已开始占用较多帧预算；建议继续观察，必要时采集短时凭据。";
			return freezeResult("notice", "浏览器画面处理有压力", summary, browserPressureEvidence(input, evidence), "performance");
		}
		if (rtt !== null && rtt >= 120) {
			return freezeResult("notice", "当前交互延迟上升", "往返时间已达到提醒阈值，但单次观测不能证明网络容量或持续故障。", evidence, "performance");
		}
		if (input.codecFallbackReason) {
			return freezeResult("notice", "画面编码发生回退", "本次会话已使用兼容路径；可采集短时凭据核对是否影响体验。", evidence.length ? evidence : ["兼容编码路径已启用"], "performance");
		}
		if (rtt === null && !input.networkFeedback && !input.senderTransportFeedback && !input.rtpVideoReady && !input.browserPipelineReady) {
			return freezeResult("waiting", "等待更多样本", "安全画面已建立，但当前还没有足够的往返或传输反馈来形成建议。", [], "none");
		}
		return freezeResult("healthy", "当前未见明显压力", "现有本地样本未触发固定提醒规则；这不是可用性承诺，也不代表后续不会变化。", evidence, "none");
	}

	return Object.freeze({ evaluate });
}));
