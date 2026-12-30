(function (root, factory) {
	"use strict";
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldViewerReadyMedia = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
	"use strict";

	const capabilityOrder = Object.freeze(["screen", "control", "clipboard", "files", "terminal", "ports", "audio", "wake", "power"]);
	const inputKeys = Object.freeze([
		"capabilities", "iceExpiresAt", "iceRenewAt", "iceServerCount", "negotiationID", "negotiationValid",
	]);

	function exactKeys(value, keys) {
		return value && typeof value === "object" && !Array.isArray(value) &&
			Object.keys(value).sort().join("\n") === keys.slice().sort().join("\n");
	}

	function canonicalCapabilities(value) {
		if (!Array.isArray(value) || value.length < 1 || value.length > capabilityOrder.length) return null;
		const selected = new Set(value);
		if (selected.size !== value.length || value.some(capability => !capabilityOrder.includes(capability))) return null;
		const canonical = capabilityOrder.filter(capability => selected.has(capability));
		const toolOnly = canonical.every(capability => ["files", "terminal", "ports", "wake", "power"].includes(capability));
		return canonical.every((capability, index) => capability === value[index]) &&
			(canonical[0] === "screen" || toolOnly) ? canonical : null;
	}

	function resolve(input) {
		if (!exactKeys(input, inputKeys)) return null;
		const capabilities = canonicalCapabilities(input.capabilities);
		if (!capabilities || typeof input.negotiationID !== "string" || typeof input.negotiationValid !== "boolean" ||
			!Number.isSafeInteger(input.iceServerCount) || input.iceServerCount < 0 || input.iceServerCount > 16 ||
			!Number.isSafeInteger(input.iceExpiresAt) || input.iceExpiresAt < 0 ||
			!Number.isSafeInteger(input.iceRenewAt) || input.iceRenewAt < 0) return null;
		const screen = capabilities.includes("screen");
		if (screen) {
			if (!input.negotiationValid || input.negotiationID === "") return null;
		} else if (input.negotiationID !== "" || input.negotiationValid || input.iceServerCount !== 0 ||
			input.iceExpiresAt !== 0 || input.iceRenewAt !== 0) {
			return null;
		}
		return Object.freeze({
			screen,
			negotiationID: screen ? input.negotiationID : "",
			retainICE: screen,
		});
	}

	return Object.freeze({ resolve });
});
