(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	else root.OpenFieldPerformanceProfile = Object.freeze(api);
}(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const encoder = new TextEncoder();
	const exportFormat = "openfield-session-performance-export";
	const payloadFormat = "openfield-session-performance-payload";
	const privacyProfile = "performance-minimum-v1";
	const canonicalEncoding = "go-encoding-json-v1";
	const targetSamples = 15;
	const sampleIntervalMs = 1000;
	const maxBytes = 64 * 1024;
	const excluded = Object.freeze([
		"account_identity", "candidate_address", "clipboard_content", "device_id", "file_metadata",
		"input_events", "session_id", "terminal_content", "viewer_identity", "wall_clock",
	]);
	const sampleKeys = Object.freeze([
		"elapsedMs", "intervalMs", "transport", "codec", "width", "height", "receivedBytes", "displayedFrames", "frameGaps", "rttMs",
		"keyframeRecoveries", "keyframeRecoveryReason", "codecFallbackReason", "streamMode", "streamPreference", "streamResolution",
		"resolutionPreference", "effectiveFps", "effectiveQuality", "effectiveMaxDimension", "pressureLevel", "pressureReason",
		"networkFeedback", "networkPressureLevel", "networkMaxDimension", "agentObservedReceiveKbps",
	]);
	const transports = Object.freeze(["local_gateway", "relay", "webrtc_direct", "webrtc_relay", "webrtc_unknown"]);
	const recoveryReasons = Object.freeze([
		"missing-keyframe", "capture-chain-gap", "canvas-change", "display-change", "webrtc-open", "webrtc-fragment-timeout",
		"webrtc-frame-size", "relay-fallback", "codec-change", "codec-fallback", "recovery-watchdog", "unspecified",
	]);
	const fallbackReasons = Object.freeze([
		"unsupported", "encoder_unavailable", "encoder_dropping", "host_policy", "decoder_unavailable", "decoder_backpressure", "decoder_timeout", "decoder_rejected", "codec_negotiation_failed",
	]);
	const pressureReasons = Object.freeze(["configured", "viewer_preference", "host_resource_guard", "encoder_pressure", "delivery_backpressure", "network_congestion", "sender_transport_pressure"]);
	const resolutionLimits = Object.freeze({ native: 0, "1440p": 2560, "1080p": 1920, "720p": 1280 });
	const networkLimits = Object.freeze([0, 2560, 1920, 1280]);

	function profileError(code, message) {
		const error = new Error(message);
		error.code = code;
		return error;
	}

	function exactKeys(value, expected) {
		if (!value || Object.getPrototypeOf(value) !== Object.prototype) return false;
		const actual = Object.keys(value).sort();
		const wanted = [...expected].sort();
		return actual.length === wanted.length && actual.every((key, index) => key === wanted[index]);
	}

	function oneOf(value, values) { return values.includes(value); }

	function safeInteger(value, minimum, maximum) {
		return Number.isSafeInteger(value) && value >= minimum && value <= maximum;
	}

	function minimumDimension(left, right) {
		if (left === 0) return right;
		if (right === 0) return left;
		return Math.min(left, right);
	}

	function normalizeSample(input, expectedElapsed) {
		if (!exactKeys(input, sampleKeys)) throw profileError("invalid_sample", "性能样本字段无效");
		if (!safeInteger(input.intervalMs, 500, 5000) || !safeInteger(input.elapsedMs, input.intervalMs, 60000) || input.elapsedMs !== expectedElapsed + input.intervalMs) {
			throw profileError("invalid_timing", "性能样本时间必须连续");
		}
		if (!oneOf(input.transport, transports) || !oneOf(input.codec, ["jpeg", "h264", "hevc"])) throw profileError("invalid_transport", "传输或编码枚举无效");
		if (!safeInteger(input.width, 1, 16384) || !safeInteger(input.height, 1, 16384)) throw profileError("invalid_canvas", "画布尺寸无效");
		if (!safeInteger(input.receivedBytes, 0, 1 << 30) || !safeInteger(input.displayedFrames, 0, 240) ||
			!safeInteger(input.frameGaps, 0, 1024) || !safeInteger(input.keyframeRecoveries, 0, 128)) throw profileError("invalid_counter", "交付计数无效");
		if (input.rttMs !== null && !safeInteger(input.rttMs, 0, 60000)) throw profileError("invalid_rtt", "往返时间无效");
		if ((input.keyframeRecoveries === 0) !== (input.keyframeRecoveryReason === null) ||
			(input.keyframeRecoveryReason !== null && !oneOf(input.keyframeRecoveryReason, recoveryReasons))) throw profileError("invalid_recovery", "关键帧恢复原因无效");
		if (input.codecFallbackReason !== null && !oneOf(input.codecFallbackReason, fallbackReasons)) throw profileError("invalid_fallback", "编码回退原因无效");
		if (!oneOf(input.streamMode, ["adaptive", "clarity", "smooth"]) || !oneOf(input.streamPreference, ["host", "clarity", "smooth"]) ||
			!Object.hasOwn(resolutionLimits, input.streamResolution) || !oneOf(input.resolutionPreference, ["host", ...Object.keys(resolutionLimits)]) ||
			!safeInteger(input.effectiveFps, 1, 60) || !safeInteger(input.effectiveQuality, 35, 92) ||
			!oneOf(input.effectiveMaxDimension, [0, 1280, 1920, 2560]) || !safeInteger(input.pressureLevel, 0, 3) || !oneOf(input.pressureReason, pressureReasons)) {
			throw profileError("invalid_stream", "实际画面策略无效");
		}
		const configured = input.pressureReason === "configured" || input.pressureReason === "viewer_preference";
		if ((input.pressureLevel === 0) !== configured || (input.pressureReason === "viewer_preference" && input.streamPreference === "host") ||
			typeof input.networkFeedback !== "boolean" || !safeInteger(input.networkPressureLevel, 0, 3) || input.networkPressureLevel > input.pressureLevel ||
			input.networkMaxDimension !== networkLimits[input.networkPressureLevel]) throw profileError("invalid_pressure", "资源压力状态无效");
		if (!input.networkFeedback) {
			if (input.networkPressureLevel !== 0 || input.networkMaxDimension !== 0 || input.agentObservedReceiveKbps !== null) throw profileError("invalid_feedback", "已停用的反馈包含观测值");
		} else if (!safeInteger(input.agentObservedReceiveKbps, 0, 1000000)) {
			throw profileError("invalid_feedback", "接收反馈观测值无效");
		}
		if (input.pressureReason === "network_congestion" && (!input.networkFeedback || input.networkPressureLevel === 0 || input.networkPressureLevel !== input.pressureLevel)) {
			throw profileError("invalid_pressure", "网络拥塞压力状态无效");
		}
		const hostLimit = resolutionLimits[input.streamResolution];
		const viewerLimit = input.resolutionPreference === "host" ? hostLimit : resolutionLimits[input.resolutionPreference];
		const configuredLimit = minimumDimension(hostLimit, viewerLimit);
		if (input.effectiveMaxDimension !== minimumDimension(configuredLimit, input.networkMaxDimension)) throw profileError("invalid_dimension", "实际分辨率上限无效");
		return {
			elapsedMs: input.elapsedMs, intervalMs: input.intervalMs, transport: input.transport, codec: input.codec,
			width: input.width, height: input.height, receivedBytes: input.receivedBytes, displayedFrames: input.displayedFrames,
			frameGaps: input.frameGaps, rttMs: input.rttMs, keyframeRecoveries: input.keyframeRecoveries,
			keyframeRecoveryReason: input.keyframeRecoveryReason, codecFallbackReason: input.codecFallbackReason,
			streamMode: input.streamMode, streamPreference: input.streamPreference, streamResolution: input.streamResolution,
			resolutionPreference: input.resolutionPreference, effectiveFps: input.effectiveFps, effectiveQuality: input.effectiveQuality,
			effectiveMaxDimension: input.effectiveMaxDimension, pressureLevel: input.pressureLevel, pressureReason: input.pressureReason,
			networkFeedback: input.networkFeedback, networkPressureLevel: input.networkPressureLevel,
			networkMaxDimension: input.networkMaxDimension, agentObservedReceiveKbps: input.agentObservedReceiveKbps,
		};
	}

	function deriveSummary(samples) {
		let totalReceivedBytes = 0, totalDisplayedFrames = 0, totalFrameGaps = 0, keyframeRecoveries = 0;
		let transportTransitions = 0, codecTransitions = 0, codecFallbackSamples = 0, networkPressureSamples = 0;
		let rttSampleCount = 0, rttTotal = 0, peakObservedReceiveKbps = 0;
		samples.forEach((sample, index) => {
			totalReceivedBytes += sample.receivedBytes;
			totalDisplayedFrames += sample.displayedFrames;
			totalFrameGaps += sample.frameGaps;
			keyframeRecoveries += sample.keyframeRecoveries;
			if (sample.codecFallbackReason !== null) codecFallbackSamples += 1;
			if (sample.networkPressureLevel > 0) networkPressureSamples += 1;
			if (sample.rttMs !== null) { rttSampleCount += 1; rttTotal += sample.rttMs; }
			peakObservedReceiveKbps = Math.max(peakObservedReceiveKbps,
				Math.floor((sample.receivedBytes * 8 + Math.floor(sample.intervalMs / 2)) / sample.intervalMs));
			if (index > 0) {
				if (sample.transport !== samples[index - 1].transport) transportTransitions += 1;
				if (sample.codec !== samples[index - 1].codec) codecTransitions += 1;
			}
		});
		return {
			sampleCount: samples.length, totalReceivedBytes, totalDisplayedFrames, totalFrameGaps, keyframeRecoveries,
			transportTransitions, codecTransitions, codecFallbackSamples, networkPressureSamples, rttSampleCount,
			averageRttMs: rttSampleCount ? Math.floor((rttTotal + Math.floor(rttSampleCount / 2)) / rttSampleCount) : null,
			peakObservedReceiveKbps,
		};
	}

	function canonicalJSON(value) {
		return JSON.stringify(value)
			.replace(/&/gu, "\\u0026")
			.replace(/</gu, "\\u003c")
			.replace(/>/gu, "\\u003e")
			.replace(/\u2028/gu, "\\u2028")
			.replace(/\u2029/gu, "\\u2029");
	}

	function base64URL(bytes) {
		let binary = "";
		for (const byte of bytes) binary += String.fromCharCode(byte);
		return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/gu, "");
	}

	function hexadecimal(bytes) { return [...bytes].map(byte => byte.toString(16).padStart(2, "0")).join(""); }

	async function digest(bytes) {
		if (!globalThis.crypto?.subtle) throw profileError("crypto_unavailable", "浏览器缺少 SHA-256 能力");
		return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
	}

	async function buildPerformanceProfile(options) {
		if (!exactKeys(options, ["productVersion", "samples"]) ||
			(options.productVersion !== "unknown" && !/^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z][0-9a-z.-]{0,31})?$/u.test(options.productVersion)) ||
			!Array.isArray(options.samples) || options.samples.length !== targetSamples) throw profileError("invalid_capture", "性能采集输入无效");
		let elapsed = 0;
		const samples = options.samples.map(sample => {
			const normalized = normalizeSample(sample, elapsed);
			elapsed = normalized.elapsedMs;
			return normalized;
		});
		const payload = {
			format: payloadFormat, version: 1, profile: privacyProfile,
			product: { name: "OpenField Remote", version: options.productVersion },
			capture: { sampleIntervalMs, targetSamples, durationMs: elapsed, completion: "target_reached" },
			samples, summary: deriveSummary(samples), excluded: [...excluded],
		};
		const payloadBytes = encoder.encode(canonicalJSON(payload));
		const payloadDigest = hexadecimal(await digest(payloadBytes));
		const envelope = {
			format: exportFormat, version: 1, algorithm: "SHA-256", canonical: canonicalEncoding,
			payload: base64URL(payloadBytes), digest: payloadDigest,
		};
		const bytes = encoder.encode(canonicalJSON(envelope));
		if (bytes.length > maxBytes) throw profileError("export_too_large", "性能采集导出超过大小上限");
		return Object.freeze({
			bytes, payload: Object.freeze(payload), preview: JSON.stringify(payload, null, 2),
			payloadDigest, fileDigest: hexadecimal(await digest(bytes)),
		});
	}

	return Object.freeze({
		buildPerformanceProfile, canonicalJSON, deriveSummary,
		contract: Object.freeze({ exportFormat, payloadFormat, privacyProfile, canonicalEncoding, targetSamples, sampleIntervalMs, maxBytes, excluded, sampleKeys }),
	});
}));
