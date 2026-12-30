(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	else root.OpenFieldBrowserPipeline = Object.freeze(api);
}(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const capacity = 16;
	const stateKeys = Object.freeze(["version", "path", "samples"]);
	const sampleKeys = Object.freeze([
		"path", "effectiveFps", "decodeMicroseconds", "avWaitMicroseconds", "drawMicroseconds", "totalMicroseconds",
	]);
	const paths = Object.freeze(["jpeg", "h264_webcodecs", "h264_rtp", "hevc_webcodecs"]);

	function exactKeys(value, expected) {
		if (!value || Object.getPrototypeOf(value) !== Object.prototype) return false;
		const actual = Object.keys(value).sort();
		const wanted = [...expected].sort();
		return actual.length === wanted.length && actual.every((key, index) => key === wanted[index]);
	}

	function safeInteger(value, minimum, maximum) {
		return Number.isSafeInteger(value) && value >= minimum && value <= maximum;
	}

	function pipelineError(code, message) {
		const error = new Error(message);
		error.code = code;
		return error;
	}

	function freezeState(path, samples) {
		return Object.freeze({ version: 1, path, samples: Object.freeze(samples) });
	}

	function initial() { return freezeState("", []); }

	function validateSample(sample) {
		if (!exactKeys(sample, sampleKeys)) throw pipelineError("invalid_sample", "浏览器流水线样本字段无效");
		if (!paths.includes(sample.path) || (sample.effectiveFps !== null && !safeInteger(sample.effectiveFps, 1, 60)) ||
			(sample.decodeMicroseconds !== null && !safeInteger(sample.decodeMicroseconds, 0, 2500000)) ||
			!safeInteger(sample.avWaitMicroseconds, 0, 100000) || !safeInteger(sample.drawMicroseconds, 0, 250000) ||
			!safeInteger(sample.totalMicroseconds, 0, 3000000) ||
			sample.totalMicroseconds < sample.avWaitMicroseconds + sample.drawMicroseconds + (sample.decodeMicroseconds || 0) ||
			(sample.path === "h264_rtp") !== (sample.decodeMicroseconds === null)) {
			throw pipelineError("invalid_sample", "浏览器流水线样本值无效");
		}
		return Object.freeze({
			path: sample.path, effectiveFps: sample.effectiveFps, decodeMicroseconds: sample.decodeMicroseconds,
			avWaitMicroseconds: sample.avWaitMicroseconds, drawMicroseconds: sample.drawMicroseconds, totalMicroseconds: sample.totalMicroseconds,
		});
	}

	function validateState(state) {
		if (!exactKeys(state, stateKeys) || state.version !== 1 || (state.path !== "" && !paths.includes(state.path)) ||
			!Array.isArray(state.samples) || state.samples.length > capacity || (state.samples.length === 0) !== (state.path === "")) {
			throw pipelineError("invalid_state", "浏览器流水线状态无效");
		}
		for (const sample of state.samples) {
			const normalized = validateSample(sample);
			if (normalized.path !== state.path) throw pipelineError("invalid_state", "浏览器流水线路径不连续");
		}
	}

	function observe(state, sample) {
		validateState(state);
		const normalized = validateSample(sample);
		const previous = state.path === normalized.path ? state.samples : [];
		return freezeState(normalized.path, [...previous.slice(-(capacity - 1)), normalized]);
	}

	function average(samples, key, nullable = false) {
		const values = nullable ? samples.map(sample => sample[key]).filter(value => value !== null) : samples.map(sample => sample[key]);
		if (!values.length) return null;
		return Math.round(values.reduce((total, value) => total + value, 0) / values.length);
	}

	function peak(samples, key, nullable = false) {
		const values = nullable ? samples.map(sample => sample[key]).filter(value => value !== null) : samples.map(sample => sample[key]);
		return values.length ? Math.max(...values) : null;
	}

	function samplePressure(sample) {
		if (sample.effectiveFps === null) return 0;
		const budget = Math.floor(1000000 / sample.effectiveFps);
		const work = sample.drawMicroseconds + (sample.decodeMicroseconds || 0);
		if (work * 2 >= budget * 3) return 3;
		if (work >= budget) return 2;
		if (work * 10 >= budget * 7) return 1;
		return 0;
	}

	function sustainedPressure(samples) {
		const recent = samples.slice(-8).filter(sample => sample.effectiveFps !== null);
		if (recent.length < 3) return 0;
		const levels = recent.map(samplePressure);
		for (let threshold = 3; threshold >= 1; threshold -= 1) {
			if (levels.filter(level => level >= threshold).length >= 3) return threshold;
		}
		return 0;
	}

	function summary(state) {
		validateState(state);
		const samples = state.samples;
		const pressureLevel = sustainedPressure(samples);
		const decodeAverage = average(samples, "decodeMicroseconds", true);
		const drawAverage = average(samples, "drawMicroseconds");
		const pressureReason = pressureLevel === 0 ? "" : decodeAverage !== null && decodeAverage >= drawAverage ? "decode" : "draw";
		return Object.freeze({
			ready: samples.filter(sample => sample.effectiveFps !== null).length >= 3,
			path: state.path,
			sampleCount: samples.length,
			decodeSampleCount: samples.filter(sample => sample.decodeMicroseconds !== null).length,
			averageDecodeMicroseconds: decodeAverage,
			peakDecodeMicroseconds: peak(samples, "decodeMicroseconds", true),
			averageAVWaitMicroseconds: average(samples, "avWaitMicroseconds"),
			peakAVWaitMicroseconds: peak(samples, "avWaitMicroseconds"),
			averageDrawMicroseconds: drawAverage,
			peakDrawMicroseconds: peak(samples, "drawMicroseconds"),
			averageTotalMicroseconds: average(samples, "totalMicroseconds"),
			peakTotalMicroseconds: peak(samples, "totalMicroseconds"),
			pressureLevel,
			pressureReason,
		});
	}

	return Object.freeze({ capacity, initial, observe, summary });
}));
