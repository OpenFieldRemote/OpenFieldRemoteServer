(function (root, factory) {
	"use strict";
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldFreshSessionReceipt = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
	"use strict";

	const capabilityOrder = Object.freeze(["screen", "control", "clipboard", "files", "terminal", "audio", "wake", "power"]);
	const planKeys = Object.freeze([
		"authorization", "canRestoreSettings", "capabilities", "credentialRequirement", "deviceID",
		"guest", "hadSignedSession", "requiresExplicitSubmit", "schemaVersion", "sessionMaterial", "transport",
	]);
	const intentKeys = Object.freeze(["authorization", "capabilities", "deviceID", "guest", "transport"]);
	const attemptKeys = Object.freeze(["expectedIntent", "milestones", "phase", "schemaVersion", "sourceMaterial"]);
	const milestoneKeys = Object.freeze(["e2ee", "explicitSubmit", "grant", "oldAuthority"]);
	const receiptKeys = Object.freeze([
		"agentGrant", "e2eeContext", "explicitSubmit", "kind", "oldAuthority", "persisted", "schemaVersion",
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

	function validIntent(intent) {
		return exactKeys(intent, intentKeys) && /^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/u.test(intent.deviceID) &&
			["assistance", "device_trust"].includes(intent.authorization) && ["auto", "relay", "p2p"].includes(intent.transport) &&
			intent.guest === false && Boolean(canonicalCapabilities(intent.capabilities));
	}

	function validPlan(plan) {
		if (!exactKeys(plan, planKeys) || plan.schemaVersion !== 1 || !canonicalCapabilities(plan.capabilities) ||
			!/^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/u.test(plan.deviceID) ||
			!["assistance", "device_trust"].includes(plan.authorization) || !["auto", "relay", "p2p"].includes(plan.transport) ||
			plan.guest !== false || typeof plan.hadSignedSession !== "boolean" || plan.canRestoreSettings !== true ||
			plan.requiresExplicitSubmit !== true || !["discarded", "not_established"].includes(plan.sessionMaterial) ||
			!["fresh_device_trust", "new_assistance_code", "reenter_assistance_code"].includes(plan.credentialRequirement)) return false;
		const expectedCredential = plan.authorization === "device_trust" ? "fresh_device_trust"
			: plan.hadSignedSession ? "new_assistance_code" : "reenter_assistance_code";
		return plan.sessionMaterial === (plan.hadSignedSession ? "discarded" : "not_established") &&
			plan.credentialRequirement === expectedCredential;
	}

	function freezeIntent(intent) {
		return Object.freeze({
			deviceID: intent.deviceID,
			authorization: intent.authorization,
			capabilities: Object.freeze(intent.capabilities.slice()),
			transport: intent.transport,
			guest: false,
		});
	}

	function freezeMilestones(oldAuthority, explicitSubmit, grant, e2ee) {
		return Object.freeze({ oldAuthority, explicitSubmit, grant, e2ee });
	}

	function createAttempt(plan) {
		if (!validPlan(plan)) return null;
		return Object.freeze({
			schemaVersion: 1,
			phase: "awaiting_submit",
			sourceMaterial: plan.sessionMaterial,
			expectedIntent: freezeIntent(plan),
			milestones: freezeMilestones(plan.sessionMaterial === "discarded" ? "discarded" : "not_established", false, false, false),
		});
	}

	function validAttempt(attempt) {
		if (!exactKeys(attempt, attemptKeys) || attempt.schemaVersion !== 1 ||
			!["awaiting_submit", "awaiting_grant", "awaiting_e2ee", "complete"].includes(attempt.phase) ||
			!["discarded", "not_established"].includes(attempt.sourceMaterial) || !validIntent(attempt.expectedIntent) ||
			!exactKeys(attempt.milestones, milestoneKeys)) return false;
		const milestones = attempt.milestones;
		if (milestones.oldAuthority !== attempt.sourceMaterial || typeof milestones.explicitSubmit !== "boolean" ||
			typeof milestones.grant !== "boolean" || typeof milestones.e2ee !== "boolean") return false;
		const expected = {
			awaiting_submit: [false, false, false],
			awaiting_grant: [true, false, false],
			awaiting_e2ee: [true, true, false],
			complete: [true, true, true],
		}[attempt.phase];
		return milestones.explicitSubmit === expected[0] && milestones.grant === expected[1] && milestones.e2ee === expected[2];
	}

	function transition(attempt, phase, explicitSubmit, grant, e2ee) {
		return Object.freeze({
			schemaVersion: 1,
			phase,
			sourceMaterial: attempt.sourceMaterial,
			expectedIntent: attempt.expectedIntent,
			milestones: freezeMilestones(attempt.sourceMaterial, explicitSubmit, grant, e2ee),
		});
	}

	function bindExplicitSubmit(attempt, intent) {
		if (!validAttempt(attempt) || attempt.phase !== "awaiting_submit" || !validIntent(intent) ||
			JSON.stringify(intent) !== JSON.stringify(attempt.expectedIntent)) return null;
		return transition(attempt, "awaiting_grant", true, false, false);
	}

	function acceptVerifiedGrant(attempt) {
		if (!validAttempt(attempt) || attempt.phase !== "awaiting_grant") return null;
		return transition(attempt, "awaiting_e2ee", true, true, false);
	}

	function acceptVerifiedE2EE(attempt) {
		if (!validAttempt(attempt) || attempt.phase !== "awaiting_e2ee") return null;
		return transition(attempt, "complete", true, true, true);
	}

	function receipt(attempt) {
		if (!validAttempt(attempt) || attempt.phase !== "complete") return null;
		return Object.freeze({
			schemaVersion: 1,
			kind: "fresh_session_after_recovery",
			oldAuthority: attempt.sourceMaterial,
			explicitSubmit: "confirmed",
			agentGrant: "verified_new_request",
			e2eeContext: "established_new_context",
			persisted: false,
		});
	}

	function validReceipt(value) {
		return exactKeys(value, receiptKeys) && value.schemaVersion === 1 && value.kind === "fresh_session_after_recovery" &&
			["discarded", "not_established"].includes(value.oldAuthority) && value.explicitSubmit === "confirmed" &&
			value.agentGrant === "verified_new_request" && value.e2eeContext === "established_new_context" && value.persisted === false;
	}

	return Object.freeze({ createAttempt, validAttempt, bindExplicitSubmit, acceptVerifiedGrant, acceptVerifiedE2EE, receipt, validReceipt });
});
