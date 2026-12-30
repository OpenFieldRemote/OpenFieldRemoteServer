(function (root) {
	"use strict";

	const MAX_BYTES = 64 * 1024;
	const MINIMUM_RECOVERY_DAYS = 30;
	const MAXIMUM_RECOVERY_DAYS = 3650;
	const ENFORCEMENT_INTERVAL_SECONDS = 3600;
	const BASE_ENTRIES = Object.freeze([
		Object.freeze({key:"server-memory-login-sessions",authority:"server-runtime",retentionRule:"maximum-or-process-restart",currentEnforcement:"runtime-enforced",erasureDisposition:"erase",erasureEnforcement:"runtime-revocation-enforced",maximumSeconds:43200}),
		Object.freeze({key:"server-sqlite-account-profile",authority:"server-sqlite",retentionRule:"account-lifecycle",currentEnforcement:"no-automatic-expiry",erasureDisposition:"pseudonymize",erasureEnforcement:"transactional-tombstone-enforced"}),
		Object.freeze({key:"server-sqlite-authentication-material",authority:"server-sqlite",retentionRule:"credential-lifecycle",currentEnforcement:"partial-lifecycle-enforced",erasureDisposition:"erase",erasureEnforcement:"transactional-delete-enforced"}),
		Object.freeze({key:"server-sqlite-recovery-workflows",authority:"server-sqlite",retentionRule:"workflow-record-retained",currentEnforcement:"no-automatic-expiry",erasureDisposition:"erase",erasureEnforcement:"transactional-delete-enforced"}),
		Object.freeze({key:"server-sqlite-audit-history",authority:"server-sqlite",retentionRule:"append-only-indefinite",currentEnforcement:"append-only-enforced",erasureDisposition:"retain-pseudonymized",erasureEnforcement:"stable-pseudonymous-reference-retained"}),
		Object.freeze({key:"server-sqlite-governance-relationships",authority:"server-sqlite",retentionRule:"indefinite-current-policy",currentEnforcement:"no-automatic-expiry",erasureDisposition:"retain-pseudonymized",erasureEnforcement:"stable-pseudonymous-reference-retained"}),
		Object.freeze({key:"browser-created-personal-exports",authority:"user",retentionRule:"user-defined",currentEnforcement:"outside-server-authority",erasureDisposition:"not-applicable",erasureEnforcement:"not-applicable"}),
		Object.freeze({key:"database-backups-logs-proxies-and-receivers",authority:"deployment",retentionRule:"deployment-defined",currentEnforcement:"outside-server-authority",erasureDisposition:"deployment-defined",erasureEnforcement:"outside-server-authority"}),
		Object.freeze({key:"agent-viewer-browser-os-and-external-idp",authority:"external-system",retentionRule:"external-system-defined",currentEnforcement:"outside-server-authority",erasureDisposition:"external-system-defined",erasureEnforcement:"outside-server-authority"}),
	]);
	const LIMITATIONS = Object.freeze([
		"disclosure-is-current-server-behavior-not-legal-advice",
		"policy-id-is-integrity-binding-not-an-independent-signature",
		"account-erasure-is-limited-to-current-server-sqlite",
		"recovery-workflow-retention-is-opt-in-and-limited-to-current-server-sqlite",
		"deployment-and-external-copies-are-not-discovered-or-enforced",
	]);
	const encoder = new TextEncoder();
	const decoder = new TextDecoder("utf-8", {fatal:true});

	function exactKeys(value, keys) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).join(",") === keys.join(","));
	}

	function canonicalJSON(value) {
		return JSON.stringify(value).replace(/[<>&\u2028\u2029]/gu, character => ({"<":"\\u003c",">":"\\u003e","&":"\\u0026","\u2028":"\\u2028","\u2029":"\\u2029"})[character]);
	}

	function validTime(value) {
		if (typeof value !== "string") return false;
		const match = /^(20\d\d|2[1-9]\d\d|3000)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.(\d{1,9}))?Z$/u.exec(value);
		if (!match) return false;
		const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
		const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
		return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day && date.getUTCHours() === hour && date.getUTCMinutes() === minute && date.getUTCSeconds() === second;
	}

	async function sha256(bytes) {
		if (!root.crypto?.subtle) throw new Error("crypto-unavailable");
		return new Uint8Array(await root.crypto.subtle.digest("SHA-256", bytes));
	}

	function hex(bytes) { return Array.from(bytes, value => value.toString(16).padStart(2, "0")).join(""); }
	function base64URL(bytes) {
		let binary = "";
		for (const value of bytes) binary += String.fromCharCode(value);
		return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/gu, "");
	}

	function exactEntry(item, expected) {
		const keys = Object.hasOwn(expected, "maximumSeconds")
			? ["key","authority","retentionRule","currentEnforcement","erasureDisposition","erasureEnforcement","maximumSeconds"]
			: ["key","authority","retentionRule","currentEnforcement","erasureDisposition","erasureEnforcement"];
		return exactKeys(item, keys) && keys.every(key => item[key] === expected[key]);
	}

	function policyFromEntries(actual) {
		if (!Array.isArray(actual) || actual.length !== BASE_ENTRIES.length || actual.some((item, index) => index !== 3 && !exactEntry(item, BASE_ENTRIES[index]))) return null;
		if (exactEntry(actual[3], BASE_ENTRIES[3])) return Object.freeze({recoveryWorkflowEnabled:false,recoveryWorkflowRetentionDays:0});
		const item = actual[3];
		const keys = ["key","authority","retentionRule","currentEnforcement","erasureDisposition","erasureEnforcement","maximumSeconds"];
		if (!exactKeys(item, keys) || item.key !== "server-sqlite-recovery-workflows" || item.authority !== "server-sqlite" ||
			item.retentionRule !== "maximum-after-terminal-state" || item.currentEnforcement !== "scheduled-delete-enforced" ||
			item.erasureDisposition !== "erase" || item.erasureEnforcement !== "scheduled-and-erasure-delete-enforced" ||
			!Number.isSafeInteger(item.maximumSeconds) || item.maximumSeconds % 86400 !== 0) return null;
		const days = item.maximumSeconds / 86400;
		if (days < MINIMUM_RECOVERY_DAYS || days > MAXIMUM_RECOVERY_DAYS) return null;
		return Object.freeze({recoveryWorkflowEnabled:true,recoveryWorkflowRetentionDays:days});
	}

	function validEnforcement(value, policy, generatedAt) {
		const keys = ["recoveryWorkflowConfigured","workerActive","intervalSeconds","state","lastAttemptAt","lastSuccessAt","lastDeletedApprovals","lastDeletedResets","lastErrorCode"];
		if (!exactKeys(value, keys) || typeof value.recoveryWorkflowConfigured !== "boolean" || typeof value.workerActive !== "boolean" ||
			!Number.isSafeInteger(value.intervalSeconds) || !Number.isSafeInteger(value.lastDeletedApprovals) || value.lastDeletedApprovals < 0 ||
			!Number.isSafeInteger(value.lastDeletedResets) || value.lastDeletedResets < 0 || typeof value.lastErrorCode !== "string") return false;
		const timeOrNull = item => item === null || validTime(item);
		if (!timeOrNull(value.lastAttemptAt) || !timeOrNull(value.lastSuccessAt) ||
			(value.lastAttemptAt !== null && Date.parse(value.lastAttemptAt) > Date.parse(generatedAt)) ||
			(value.lastSuccessAt !== null && Date.parse(value.lastSuccessAt) > Date.parse(generatedAt))) return false;
		if (!policy.recoveryWorkflowEnabled) return value.recoveryWorkflowConfigured === false && value.workerActive === false && value.intervalSeconds === 0 &&
			value.state === "disabled" && value.lastAttemptAt === null && value.lastSuccessAt === null && value.lastDeletedApprovals === 0 &&
			value.lastDeletedResets === 0 && value.lastErrorCode === "";
		if (!value.recoveryWorkflowConfigured || !value.workerActive || value.intervalSeconds !== ENFORCEMENT_INTERVAL_SECONDS || !["waiting","ready","degraded"].includes(value.state)) return false;
		if (value.state === "waiting") return value.lastAttemptAt === null && value.lastSuccessAt === null && value.lastDeletedApprovals === 0 && value.lastDeletedResets === 0 && value.lastErrorCode === "";
		if (value.state === "ready") return value.lastAttemptAt !== null && value.lastSuccessAt === value.lastAttemptAt && value.lastErrorCode === "";
		return value.lastAttemptAt !== null && value.lastErrorCode === "recovery-workflow-retention-failed" &&
			(value.lastSuccessAt === null || Date.parse(value.lastSuccessAt) <= Date.parse(value.lastAttemptAt));
	}

	async function validate(bytes, headers) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_BYTES) throw new Error("file-size");
		if ((headers?.get?.("Content-Type") || "") !== "application/vnd.openfield.account-retention+json; version=3; charset=utf-8") throw new Error("content-type");
		const text = decoder.decode(bytes);
		let disclosure;
		try { disclosure = JSON.parse(text); } catch { throw new Error("json"); }
		const policy = policyFromEntries(disclosure?.entries);
		if (canonicalJSON(disclosure) !== text || !exactKeys(disclosure, ["format","version","profile","generatedAt","product","canonical","policyId","entries","limitations","enforcement"]) ||
			disclosure.format !== "openfield-account-retention-disclosure" || disclosure.version !== 3 || disclosure.profile !== "current-retention-behavior-v3" ||
			!validTime(disclosure.generatedAt) || !exactKeys(disclosure.product, ["name","version"]) || disclosure.product.name !== "OpenField Remote" ||
			typeof disclosure.product.version !== "string" || disclosure.product.version !== disclosure.product.version.trim() || disclosure.product.version.length < 1 || disclosure.product.version.length > 64 ||
			disclosure.canonical !== "go-encoding-json-v1" || !policy || !Array.isArray(disclosure.limitations) ||
			disclosure.limitations.length !== LIMITATIONS.length || disclosure.limitations.some((value, index) => value !== LIMITATIONS[index]) ||
			!validEnforcement(disclosure.enforcement, policy, disclosure.generatedAt)) throw new Error("contract");
		const binding = {domain:"openfield-account-retention-policy-v3",version:3,entries:disclosure.entries};
		const policyID = `sha256-${base64URL(await sha256(encoder.encode(canonicalJSON(binding))))}`;
		if (disclosure.policyId !== policyID) throw new Error("policy-id");
		const fileDigest = await sha256(bytes);
		let binary = "";
		for (const value of fileDigest) binary += String.fromCharCode(value);
		const length = headers?.get?.("Content-Length") || "";
		if (length !== "" && length !== String(bytes.length) || (headers?.get?.("Content-Digest") || "") !== `sha-256=:${btoa(binary)}:` ||
			(headers?.get?.("X-OpenField-Account-Retention-Policy-Id") || "") !== policyID ||
			(headers?.get?.("X-OpenField-Account-Retention-Entries") || "") !== String(BASE_ENTRIES.length) ||
			(headers?.get?.("X-OpenField-Account-Retention-Recovery-Workflow-Enforced") || "") !== String(disclosure.enforcement.state === "ready") ||
			(headers?.get?.("X-OpenField-Account-Retention-Enforcement-State") || "") !== disclosure.enforcement.state ||
			(headers?.get?.("X-OpenField-Account-Retention-Erasure-Ready") || "") !== "false") throw new Error("response-binding");
		return Object.freeze({disclosure:Object.freeze(disclosure),policy,policyId:policyID,fileSha256:hex(fileDigest),
			recoveryWorkflowEnforced:disclosure.enforcement.state === "ready",enforcementState:disclosure.enforcement.state,erasureReady:false});
	}

	const api = Object.freeze({validate,baseEntries:BASE_ENTRIES,limitations:LIMITATIONS,maxBytes:MAX_BYTES});
	root.OpenFieldAccountRetention = api;
	if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
