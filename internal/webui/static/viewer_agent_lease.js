(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldViewerAgentLease = api;
})(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const probeIntervalMilliseconds = 5000;
	const leaseMilliseconds = 20000;
	const challengePattern = /^[A-Za-z0-9_-]{21}[AQgw]$/u;

	function validTime(value) {
		return Number.isFinite(value) && value >= 0;
	}

	function validChallenge(value) {
		return typeof value === "string" && challengePattern.test(value);
	}

	function freeze(state) {
		return Object.freeze({
			lastReceiptAt: state.lastReceiptAt,
			outstanding: state.outstanding,
			outstandingAt: state.outstandingAt,
		});
	}

	function valid(state) {
		return Boolean(state && validTime(state.lastReceiptAt) &&
			(state.outstanding === "" && state.outstandingAt === null ||
				validChallenge(state.outstanding) && validTime(state.outstandingAt) && state.outstandingAt >= state.lastReceiptAt));
	}

	function initial(now) {
		if (!validTime(now)) return null;
		return freeze({ lastReceiptAt: now, outstanding: "", outstandingAt: null });
	}

	function expired(state, now) {
		return !valid(state) || !validTime(now) || now < state.lastReceiptAt || now - state.lastReceiptAt >= leaseMilliseconds;
	}

	function prepare(state, challenge, now) {
		if (!valid(state) || !validChallenge(challenge) || !validTime(now) || now < state.lastReceiptAt ||
			state.outstanding !== "" || expired(state, now)) return null;
		return freeze({ ...state, outstanding: challenge, outstandingAt: now });
	}

	function accept(state, challenge, now) {
		if (!valid(state) || !validChallenge(challenge) || challenge !== state.outstanding ||
			!validTime(now) || now < state.outstandingAt || expired(state, now)) return null;
		return freeze({ lastReceiptAt: now, outstanding: "", outstandingAt: null });
	}

	return Object.freeze({ probeIntervalMilliseconds, leaseMilliseconds, validChallenge, valid, initial, expired, prepare, accept });
});
