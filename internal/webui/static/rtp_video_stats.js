(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	else root.OpenFieldRTPVideoStats = Object.freeze(api);
}(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const capacity = 8;
	const maximumSafe = Number.MAX_SAFE_INTEGER;
	const stateKeys = Object.freeze(["version", "baseline", "samples"]);
	const snapshotKeys = Object.freeze([
		"sampledAtMilliseconds", "effectiveFps", "packetsReceived", "packetsLost", "jitterMicroseconds",
		"framesDecoded", "framesDropped", "totalDecodeMicroseconds", "jitterBufferDelayMicroseconds",
		"jitterBufferEmittedCount", "nackCount", "pliCount", "firCount", "powerEfficientDecoder",
	]);
	const sampleKeys = Object.freeze([
		"intervalMilliseconds", "lossPercent", "jitterMicroseconds", "averageDecodeMicroseconds",
		"averageJitterBufferMicroseconds", "dropPercent", "nackCount", "pliCount", "firCount",
		"pressureLevel", "pressureReason", "powerEfficientDecoder",
	]);
	const optionalCounters = Object.freeze([
		"framesDecoded", "framesDropped", "totalDecodeMicroseconds", "jitterBufferDelayMicroseconds",
		"jitterBufferEmittedCount", "nackCount", "pliCount", "firCount",
	]);

	function exactKeys(value, expected) {
		if (!value || Object.getPrototypeOf(value) !== Object.prototype) return false;
		const actual = Object.keys(value).sort();
		const wanted = [...expected].sort();
		return actual.length === wanted.length && actual.every((key, index) => key === wanted[index]);
	}

	function safeInteger(value, minimum = 0, maximum = maximumSafe) {
		return Number.isSafeInteger(value) && value >= minimum && value <= maximum;
	}

	function statsError(code, message) {
		const error = new Error(message);
		error.code = code;
		return error;
	}

	function freezeState(baseline, samples) {
		return Object.freeze({ version: 1, baseline, samples: Object.freeze(samples) });
	}

	function initial() { return freezeState(null, []); }

	function optionalCounter(value) { return value === null || safeInteger(value); }

	function validateSnapshot(snapshot) {
		if (!exactKeys(snapshot, snapshotKeys) || !safeInteger(snapshot.sampledAtMilliseconds) ||
			!safeInteger(snapshot.effectiveFps, 1, 60) || !safeInteger(snapshot.packetsReceived) ||
			!safeInteger(snapshot.packetsLost, -1000000000) ||
			(snapshot.jitterMicroseconds !== null && !safeInteger(snapshot.jitterMicroseconds, 0, 60000000)) ||
			!optionalCounters.every(key => optionalCounter(snapshot[key])) ||
			(typeof snapshot.powerEfficientDecoder !== "boolean" && snapshot.powerEfficientDecoder !== null) ||
			(snapshot.totalDecodeMicroseconds !== null && snapshot.framesDecoded === null) ||
			(snapshot.jitterBufferDelayMicroseconds !== null && snapshot.jitterBufferEmittedCount === null)) {
			throw statsError("invalid_snapshot", "RTP 视频统计快照无效");
		}
		return Object.freeze({
			sampledAtMilliseconds: snapshot.sampledAtMilliseconds, effectiveFps: snapshot.effectiveFps,
			packetsReceived: snapshot.packetsReceived, packetsLost: snapshot.packetsLost,
			jitterMicroseconds: snapshot.jitterMicroseconds, framesDecoded: snapshot.framesDecoded,
			framesDropped: snapshot.framesDropped, totalDecodeMicroseconds: snapshot.totalDecodeMicroseconds,
			jitterBufferDelayMicroseconds: snapshot.jitterBufferDelayMicroseconds,
			jitterBufferEmittedCount: snapshot.jitterBufferEmittedCount, nackCount: snapshot.nackCount,
			pliCount: snapshot.pliCount, firCount: snapshot.firCount,
			powerEfficientDecoder: snapshot.powerEfficientDecoder,
		});
	}

	function validateSample(sample) {
		if (!exactKeys(sample, sampleKeys) || !safeInteger(sample.intervalMilliseconds, 250, 10000) ||
			!safeInteger(sample.lossPercent, 0, 100) ||
			(sample.jitterMicroseconds !== null && !safeInteger(sample.jitterMicroseconds, 0, 60000000)) ||
			(sample.averageDecodeMicroseconds !== null && !safeInteger(sample.averageDecodeMicroseconds, 0, 2500000)) ||
			(sample.averageJitterBufferMicroseconds !== null && !safeInteger(sample.averageJitterBufferMicroseconds, 0, 60000000)) ||
			(sample.dropPercent !== null && !safeInteger(sample.dropPercent, 0, 100)) ||
			!["nackCount", "pliCount", "firCount"].every(key => sample[key] === null || safeInteger(sample[key])) ||
			!safeInteger(sample.pressureLevel, 0, 3) || !["", "network", "decode", "playout"].includes(sample.pressureReason) ||
			((sample.pressureLevel === 0) !== (sample.pressureReason === "")) ||
			(typeof sample.powerEfficientDecoder !== "boolean" && sample.powerEfficientDecoder !== null)) {
			throw statsError("invalid_sample", "RTP 视频统计增量无效");
		}
	}

	function validateState(state) {
		if (!exactKeys(state, stateKeys) || state.version !== 1 || (state.baseline !== null && !exactKeys(state.baseline, snapshotKeys)) ||
			!Array.isArray(state.samples) || state.samples.length > capacity) throw statsError("invalid_state", "RTP 视频统计状态无效");
		if (state.baseline !== null) validateSnapshot(state.baseline);
		for (const sample of state.samples) validateSample(sample);
	}

	function optionalDelta(current, previous, key) {
		if (current[key] === null || previous[key] === null) return null;
		return current[key] - previous[key];
	}

	function level(value, thresholds) {
		if (value === null) return 0;
		if (value >= thresholds[2]) return 3;
		if (value >= thresholds[1]) return 2;
		if (value >= thresholds[0]) return 1;
		return 0;
	}

	function pressure(effectiveFps, lossPercent, jitterMicroseconds, averageDecodeMicroseconds, averageJitterBufferMicroseconds, dropPercent) {
		const budget = Math.floor(1000000 / effectiveFps);
		const network = Math.max(level(lossPercent, [2, 5, 10]), level(jitterMicroseconds, [20000, 50000, 100000]));
		const decode = averageDecodeMicroseconds === null ? 0 :
			averageDecodeMicroseconds * 2 >= budget * 3 ? 3 : averageDecodeMicroseconds >= budget ? 2 :
			averageDecodeMicroseconds * 10 >= budget * 7 ? 1 : 0;
		const playout = Math.max(level(dropPercent, [2, 5, 10]), level(averageJitterBufferMicroseconds, [50000, 100000, 150000]));
		const pressureLevel = Math.max(network, decode, playout);
		const pressureReason = pressureLevel === 0 ? "" : network === pressureLevel ? "network" : decode === pressureLevel ? "decode" : "playout";
		return { pressureLevel, pressureReason };
	}

	function observe(state, snapshot) {
		validateState(state);
		const current = validateSnapshot(snapshot);
		if (state.baseline === null) return freezeState(current, []);
		const previous = state.baseline;
		const intervalMilliseconds = current.sampledAtMilliseconds - previous.sampledAtMilliseconds;
		const reset = intervalMilliseconds < 250 || intervalMilliseconds > 10000 || current.packetsReceived < previous.packetsReceived ||
			optionalCounters.some(key => current[key] !== null && previous[key] !== null && current[key] < previous[key]);
		if (reset) return freezeState(current, []);

		const packetsReceived = current.packetsReceived - previous.packetsReceived;
		const packetsLost = current.packetsLost - previous.packetsLost;
		const framesDecoded = optionalDelta(current, previous, "framesDecoded");
		const framesDropped = optionalDelta(current, previous, "framesDropped");
		const active = packetsReceived > 0 || packetsLost !== 0 || (framesDecoded !== null && framesDecoded > 0) || (framesDropped !== null && framesDropped > 0);
		if (!active) return freezeState(current, []);

		const positiveLost = Math.max(0, packetsLost);
		const lossDenominator = packetsReceived + positiveLost;
		const lossPercent = lossDenominator ? Math.min(100, Math.round(positiveLost * 100 / lossDenominator)) : 0;
		const decodeTime = optionalDelta(current, previous, "totalDecodeMicroseconds");
		const averageDecodeMicroseconds = framesDecoded !== null && framesDecoded > 0 && decodeTime !== null
			? Math.min(2500000, Math.round(decodeTime / framesDecoded)) : null;
		const jitterBufferDelay = optionalDelta(current, previous, "jitterBufferDelayMicroseconds");
		const jitterBufferEmitted = optionalDelta(current, previous, "jitterBufferEmittedCount");
		const averageJitterBufferMicroseconds = jitterBufferEmitted !== null && jitterBufferEmitted > 0 && jitterBufferDelay !== null
			? Math.min(60000000, Math.round(jitterBufferDelay / jitterBufferEmitted)) : null;
		const dropDenominator = (framesDecoded || 0) + (framesDropped || 0);
		const dropPercent = framesDecoded !== null && framesDropped !== null && dropDenominator > 0
			? Math.min(100, Math.round(framesDropped * 100 / dropDenominator)) : null;
		const result = pressure(current.effectiveFps, lossPercent, current.jitterMicroseconds,
			averageDecodeMicroseconds, averageJitterBufferMicroseconds, dropPercent);
		const sample = Object.freeze({
			intervalMilliseconds, lossPercent, jitterMicroseconds: current.jitterMicroseconds,
			averageDecodeMicroseconds, averageJitterBufferMicroseconds, dropPercent,
			nackCount: optionalDelta(current, previous, "nackCount"), pliCount: optionalDelta(current, previous, "pliCount"),
			firCount: optionalDelta(current, previous, "firCount"), pressureLevel: result.pressureLevel,
			pressureReason: result.pressureReason, powerEfficientDecoder: current.powerEfficientDecoder,
		});
		validateSample(sample);
		return freezeState(current, [...state.samples.slice(-(capacity - 1)), sample]);
	}

	function average(samples, key) {
		const values = samples.map(sample => sample[key]).filter(value => value !== null);
		return values.length ? Math.round(values.reduce((total, value) => total + value, 0) / values.length) : null;
	}

	function peak(samples, key) {
		const values = samples.map(sample => sample[key]).filter(value => value !== null);
		return values.length ? Math.max(...values) : null;
	}

	function total(samples, key) {
		const values = samples.map(sample => sample[key]).filter(value => value !== null);
		return values.length ? values.reduce((sum, value) => sum + value, 0) : null;
	}

	function sustainedPressure(samples) {
		if (samples.length < 3) return { pressureLevel: 0, pressureReason: "" };
		let pressureLevel = 0;
		for (let threshold = 3; threshold >= 1; threshold -= 1) {
			if (samples.filter(sample => sample.pressureLevel >= threshold).length >= 3) {
				pressureLevel = threshold;
				break;
			}
		}
		if (pressureLevel === 0) return { pressureLevel: 0, pressureReason: "" };
		const reasons = { network: 0, decode: 0, playout: 0 };
		for (const sample of samples) if (sample.pressureLevel >= pressureLevel) reasons[sample.pressureReason] += 1;
		const pressureReason = ["network", "decode", "playout"].reduce((selected, reason) => reasons[reason] > reasons[selected] ? reason : selected, "network");
		return { pressureLevel, pressureReason };
	}

	function summary(state) {
		validateState(state);
		const samples = state.samples;
		const pressureResult = sustainedPressure(samples);
		const latest = samples.length ? samples[samples.length - 1] : null;
		return Object.freeze({
			ready: samples.length >= 3, sampleCount: samples.length,
			averageLossPercent: average(samples, "lossPercent"), peakLossPercent: peak(samples, "lossPercent"),
			averageJitterMicroseconds: average(samples, "jitterMicroseconds"), peakJitterMicroseconds: peak(samples, "jitterMicroseconds"),
			averageDecodeMicroseconds: average(samples, "averageDecodeMicroseconds"), peakDecodeMicroseconds: peak(samples, "averageDecodeMicroseconds"),
			averageJitterBufferMicroseconds: average(samples, "averageJitterBufferMicroseconds"),
			peakJitterBufferMicroseconds: peak(samples, "averageJitterBufferMicroseconds"),
			averageDropPercent: average(samples, "dropPercent"), peakDropPercent: peak(samples, "dropPercent"),
			nackCount: total(samples, "nackCount"), pliCount: total(samples, "pliCount"), firCount: total(samples, "firCount"),
			powerEfficientDecoder: latest?.powerEfficientDecoder ?? null,
			pressureLevel: pressureResult.pressureLevel, pressureReason: pressureResult.pressureReason,
		});
	}

	return Object.freeze({ capacity, initial, observe, summary });
}));
