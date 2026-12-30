(function (root, factory) {
	"use strict";
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldSessionDataBoundary = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
	"use strict";

	const keys = Object.freeze([
		"microphoneCapture", "mutable", "osUnlockCredentials", "sessionPreferences",
		"signature", "systemAudioCapture", "version",
	]);

	function exactKeys(value) {
		return value && typeof value === "object" && !Array.isArray(value) &&
			Object.keys(value).sort().join("\n") === keys.slice().sort().join("\n");
	}

	function normalize(value) {
		if (!exactKeys(value) || value.version !== 1 || value.mutable !== false ||
			value.osUnlockCredentials !== "not_collected" || value.microphoneCapture !== "not_implemented" ||
			value.systemAudioCapture !== "explicit_host_opt_in" || value.sessionPreferences !== "viewer_memory_only" ||
			typeof value.signature !== "string" || !/^[A-Za-z0-9_-]{86}$/u.test(value.signature)) return null;
		return Object.freeze({
			version: 1,
			osUnlockCredentials: value.osUnlockCredentials,
			microphoneCapture: value.microphoneCapture,
			systemAudioCapture: value.systemAudioCapture,
			sessionPreferences: value.sessionPreferences,
			mutable: false,
			signature: value.signature,
		});
	}

	function validID(value) {
		return typeof value === "string" && value.length >= 1 && value.length <= 255 && !/[\r\n\0]/u.test(value);
	}

	function payload(sessionID, deviceID, value) {
		const boundary = normalize(value);
		if (!boundary || !validID(sessionID) || !validID(deviceID)) return "";
		return `openfield-session-data-boundary-v1\n${sessionID}\n${deviceID}\n${boundary.version}\n${boundary.osUnlockCredentials}\n${boundary.microphoneCapture}\n${boundary.systemAudioCapture}\n${boundary.sessionPreferences}\n${boundary.mutable}`;
	}

	function projection(value, verified, secureReady) {
		const boundary = normalize(value);
		if (!boundary || verified !== true) return Object.freeze({
			status: "unavailable", credential: "unverified", microphone: "unverified",
			audio: "unverified", preferences: "unverified",
		});
		return Object.freeze({
			status: secureReady === true ? "verified_e2ee" : "verified_waiting_e2ee",
			credential: "not_collected", microphone: "not_implemented",
			audio: "explicit_host_opt_in", preferences: "viewer_memory_only",
		});
	}

	return Object.freeze({ normalize, payload, projection });
});
