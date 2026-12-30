(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldScreenDeliveryLease = api;
})(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const checkIntervalMilliseconds = 3000;
	const leaseMilliseconds = 12000;
	const recoveryMilliseconds = 8000;
	const modes = Object.freeze(["active", "suspended", "recovering"]);

	function validTime(value) {
		return Number.isFinite(value) && value >= 0;
	}

	function validWatermark(value) {
		return Number.isSafeInteger(value) && value >= 0;
	}

	function freeze(state) {
		return Object.freeze({
			mode: state.mode,
			lastProofAt: state.lastProofAt,
			recoveryAt: state.recoveryAt,
			captureId: state.captureId,
			displayEpoch: state.displayEpoch,
		});
	}

	function valid(state) {
		return Boolean(state && modes.includes(state.mode) && validTime(state.lastProofAt) &&
			validWatermark(state.captureId) && validWatermark(state.displayEpoch) &&
			(state.mode === "recovering"
				? validTime(state.recoveryAt) && state.recoveryAt >= state.lastProofAt && state.captureId === 0 && state.displayEpoch === 0
				: state.recoveryAt === null));
	}

	function initial(now) {
		if (!validTime(now)) return null;
		return freeze({ mode: "active", lastProofAt: now, recoveryAt: null, captureId: 0, displayEpoch: 0 });
	}

	function status(state, now) {
		if (!valid(state) || !validTime(now) || now < state.lastProofAt) return "invalid";
		if (state.mode === "suspended") return "suspended";
		if (state.mode === "recovering") {
			if (now < state.recoveryAt) return "invalid";
			return now - state.recoveryAt >= recoveryMilliseconds ? "expired" : "recovering";
		}
		return now - state.lastProofAt >= leaseMilliseconds ? "recover" : "current";
	}

	function suspend(state) {
		if (!valid(state)) return null;
		if (state.mode === "suspended") return state;
		return freeze({ ...state, mode: "suspended", recoveryAt: null });
	}

	function resume(state, now) {
		if (!valid(state) || state.mode !== "suspended" || !validTime(now)) return null;
		return freeze({ mode: "active", lastProofAt: now, recoveryAt: null, captureId: 0, displayEpoch: 0 });
	}

	function beginRecovery(state, now) {
		if (status(state, now) !== "recover") return null;
		return freeze({ mode: "recovering", lastProofAt: state.lastProofAt, recoveryAt: now, captureId: 0, displayEpoch: 0 });
	}

	function invalidateWatermark(state) {
		if (!valid(state)) return null;
		if (state.captureId === 0 && state.displayEpoch === 0) return state;
		return freeze({ ...state, captureId: 0, displayEpoch: 0 });
	}

	function acceptFrame(state, captureId, displayEpoch, now) {
		const currentStatus = status(state, now);
		if ((currentStatus !== "current" && currentStatus !== "recovering") || captureId < 1 || displayEpoch < 1 ||
			!validWatermark(captureId) || !validWatermark(displayEpoch)) return null;
		if (state.mode === "active" && (displayEpoch < state.displayEpoch ||
			(displayEpoch === state.displayEpoch && captureId <= state.captureId))) return null;
		return freeze({ mode: "active", lastProofAt: now, recoveryAt: null, captureId, displayEpoch });
	}

	function acceptIdle(state, captureId, displayEpoch, now) {
		if (status(state, now) !== "current" || state.mode !== "active" || state.captureId < 1 || state.displayEpoch < 1 ||
			captureId !== state.captureId || displayEpoch !== state.displayEpoch) return null;
		return freeze({ ...state, lastProofAt: now });
	}

	return Object.freeze({
		checkIntervalMilliseconds, leaseMilliseconds, recoveryMilliseconds,
		valid, initial, status, suspend, resume, beginRecovery, invalidateWatermark, acceptFrame, acceptIdle,
	});
});
