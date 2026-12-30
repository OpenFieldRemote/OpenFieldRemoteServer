(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldScreenHostPolicy = api;
})(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	function freeze(state) {
		return Object.freeze({
			paused: state.paused,
			recovering: state.recovering,
			revision: state.revision,
			resumeAfterCaptureId: state.resumeAfterCaptureId,
		});
	}

	function valid(state) {
		return Boolean(state && typeof state.paused === "boolean" && typeof state.recovering === "boolean" &&
			Number.isSafeInteger(state.revision) && state.revision >= 0 &&
			Number.isSafeInteger(state.resumeAfterCaptureId) && state.resumeAfterCaptureId >= 0 &&
			!(state.paused && state.recovering));
	}

	function initial() {
		return freeze({ paused: false, recovering: false, revision: 0, resumeAfterCaptureId: 0 });
	}

	function accept(state, paused, revision, resumeAfterCaptureId, viewerAcceptsFrames) {
		if (!valid(state) || typeof paused !== "boolean" || typeof viewerAcceptsFrames !== "boolean" ||
			!Number.isSafeInteger(revision) || revision < 1 ||
			!Number.isSafeInteger(resumeAfterCaptureId) || resumeAfterCaptureId < 0) return null;
		if (revision < state.revision) return state;
		if (revision === state.revision) {
			return paused === state.paused && resumeAfterCaptureId === state.resumeAfterCaptureId ? state : null;
		}
		return freeze({
			paused,
			recovering: !paused && viewerAcceptsFrames,
			revision,
			resumeAfterCaptureId,
		});
	}

	function displayedKeyFrame(state, captureId, keyFrame) {
		if (!valid(state) || !Number.isSafeInteger(captureId) || captureId < 1 || typeof keyFrame !== "boolean") return null;
		if (!state.recovering || !keyFrame || captureId <= state.resumeAfterCaptureId) return state;
		return freeze({ ...state, recovering: false });
	}

	function acceptsFrames(state) {
		return valid(state) && !state.paused;
	}

	function blocksInput(state) {
		return !valid(state) || state.paused || state.recovering;
	}

	return Object.freeze({ initial, valid, accept, displayedKeyFrame, acceptsFrames, blocksInput });
});
