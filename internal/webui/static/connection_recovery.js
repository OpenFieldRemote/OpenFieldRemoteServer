(function (root, factory) {
	"use strict";
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldConnectionRecovery = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
	"use strict";

	const capabilityOrder = Object.freeze(["screen", "control", "clipboard", "files", "terminal", "audio", "wake", "power"]);
	const publicIntentKeys = Object.freeze([
		"authorization", "capabilities", "deviceID", "directoryAccess", "directoryIdentityKey",
		"directoryOnline", "directoryStatus", "guest", "mode", "transport",
	]);
	const planKeys = Object.freeze([
		"authorization", "canRestoreSettings", "capabilities", "credentialRequirement", "deviceID",
		"guest", "hadSignedSession", "requiresExplicitSubmit", "schemaVersion", "sessionMaterial", "transport",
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
		return canonical.every((capability, index) => capability === value[index]) ? canonical : null;
	}

	function validScreenDependency(capabilities) {
		return capabilities.includes("screen") ||
			capabilities.every(capability => ["files", "terminal", "wake", "power"].includes(capability));
	}

	function validPublicIntent(intent) {
		if (!exactKeys(intent, publicIntentKeys)) return false;
		const capabilities = canonicalCapabilities(intent.capabilities);
		if (!/^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/u.test(intent.deviceID) ||
			!["assistance", "device_trust"].includes(intent.authorization) ||
			!["auto", "relay", "p2p"].includes(intent.transport) || typeof intent.guest !== "boolean" ||
			!["watch", "control"].includes(intent.mode) || !capabilities ||
			typeof intent.directoryIdentityKey !== "string" || ![null, true, false].includes(intent.directoryOnline) ||
			!["", "active", "revoked"].includes(intent.directoryStatus) || !["", "view", "control"].includes(intent.directoryAccess)) return false;
		if (intent.directoryIdentityKey && !/^[A-Za-z0-9_-]{43}$/u.test(intent.directoryIdentityKey)) return false;
		if (intent.guest && intent.authorization !== "assistance") return false;
		if ((capabilities.includes("control") ? "control" : "watch") !== intent.mode) return false;
		if (!validScreenDependency(capabilities)) return false;
		return true;
	}

	function createPlan(intent, hadSignedSession) {
		if (!validPublicIntent(intent) || typeof hadSignedSession !== "boolean") return null;
		const credentialRequirement = intent.guest ? "new_share"
			: intent.authorization === "device_trust" ? "fresh_device_trust"
			: hadSignedSession ? "new_assistance_code" : "reenter_assistance_code";
		return Object.freeze({
			schemaVersion: 1,
			deviceID: intent.deviceID,
			authorization: intent.authorization,
			capabilities: Object.freeze(intent.capabilities.slice()),
			transport: intent.transport,
			guest: intent.guest,
			hadSignedSession,
			sessionMaterial: hadSignedSession ? "discarded" : "not_established",
			credentialRequirement,
			canRestoreSettings: !intent.guest,
			requiresExplicitSubmit: true,
		});
	}

	function validPlan(plan) {
		const capabilities = canonicalCapabilities(plan?.capabilities);
		if (!exactKeys(plan, planKeys) || plan.schemaVersion !== 1 || !capabilities || !validScreenDependency(capabilities) ||
			!/^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/u.test(plan.deviceID) ||
			!["assistance", "device_trust"].includes(plan.authorization) || !["auto", "relay", "p2p"].includes(plan.transport) ||
			typeof plan.guest !== "boolean" || typeof plan.hadSignedSession !== "boolean" ||
			typeof plan.canRestoreSettings !== "boolean" || plan.requiresExplicitSubmit !== true ||
			!["discarded", "not_established"].includes(plan.sessionMaterial) ||
			!["new_share", "fresh_device_trust", "new_assistance_code", "reenter_assistance_code"].includes(plan.credentialRequirement)) return false;
		if (plan.sessionMaterial !== (plan.hadSignedSession ? "discarded" : "not_established")) return false;
		const expectedCredential = plan.guest ? "new_share"
			: plan.authorization === "device_trust" ? "fresh_device_trust"
			: plan.hadSignedSession ? "new_assistance_code" : "reenter_assistance_code";
		return plan.credentialRequirement === expectedCredential && plan.canRestoreSettings === !plan.guest &&
			(!plan.guest || plan.authorization === "assistance");
	}

	function restoreValues(plan) {
		if (!validPlan(plan) || !plan.canRestoreSettings) return null;
		return Object.freeze({
			deviceID: plan.deviceID,
			authorization: plan.authorization,
			capabilities: Object.freeze(plan.capabilities.slice()),
			transport: plan.transport,
		});
	}

	return Object.freeze({ capabilityOrder, createPlan, validPlan, restoreValues });
});
