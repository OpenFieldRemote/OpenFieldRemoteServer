(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldScreenDemand = api;
})(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const probeTimeoutMilliseconds = 2000;
	const demands = Object.freeze(["active", "suspended"]);
	const supports = Object.freeze(["probing", "supported", "unsupported"]);

	function freeze(state) {
		return Object.freeze({
			desired: state.desired,
			support: state.support,
			revision: state.revision,
			acknowledgedRevision: state.acknowledgedRevision,
			acknowledgedDemand: state.acknowledgedDemand,
			blocked: state.blocked,
		});
	}

	function valid(state) {
		return Boolean(state && ["unknown", ...demands].includes(state.desired) && supports.includes(state.support) &&
			Number.isSafeInteger(state.revision) && state.revision >= 0 &&
			Number.isSafeInteger(state.acknowledgedRevision) && state.acknowledgedRevision >= 0 && state.acknowledgedRevision <= state.revision &&
			["unknown", ...demands].includes(state.acknowledgedDemand) && typeof state.blocked === "boolean");
	}

	function initial() {
		return freeze({ desired: "unknown", support: "probing", revision: 0, acknowledgedRevision: 0, acknowledgedDemand: "unknown", blocked: false });
	}

	function request(state, demand) {
		if (!valid(state) || !demands.includes(demand)) return null;
		if (state.desired === demand) return state;
		if (state.revision >= Number.MAX_SAFE_INTEGER) return null;
		const first = state.desired === "unknown";
		return freeze({
			...state,
			desired: demand,
			revision: state.revision + 1,
			blocked: demand === "suspended" || (!first && state.support !== "unsupported"),
		});
	}

	function acknowledge(state, revision, demand) {
		if (!valid(state) || !Number.isSafeInteger(revision) || revision < 1 || revision > Number.MAX_SAFE_INTEGER || !demands.includes(demand)) return null;
		if (state.support === "unsupported") return state;
		if (revision !== state.revision || demand !== state.desired) return freeze({ ...state, support: "supported" });
		return freeze({
			...state,
			support: "supported",
			acknowledgedRevision: revision,
			acknowledgedDemand: demand,
			blocked: demand === "suspended",
		});
	}

	function probeExpired(state) {
		if (!valid(state) || state.support !== "probing") return state;
		return freeze({ ...state, support: "unsupported", blocked: state.desired === "suspended" });
	}

	function acceptsFrames(state) {
		return valid(state) && !state.blocked;
	}

	function desired(options) {
		if (!options || typeof options.userSuspended !== "boolean" ||
			typeof options.pageHidden !== "boolean" || typeof options.pictureInPictureActive !== "boolean") return null;
		return options.userSuspended || (options.pageHidden && !options.pictureInPictureActive) ? "suspended" : "active";
	}

	return Object.freeze({ probeTimeoutMilliseconds, demands, initial, valid, request, acknowledge, probeExpired, acceptsFrames, desired });
});
