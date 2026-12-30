(() => {
	"use strict";

	const capabilityOrder = Object.freeze(["screen", "control", "clipboard", "files", "terminal", "ports", "audio", "wake", "power"]);
	const templateKeys = "allowedCapabilities,createdAt,enforced,id,maxSessionDuration,maxTrustLease,name,revision,updatedAt";
	const idPattern = /^policy-template-[A-Za-z0-9_-]{16}$/u;

	function exactObject(value, keys) {
		return value !== null && typeof value === "object" && !Array.isArray(value) && Object.keys(value).sort().join(",") === keys;
	}

	function validText(value, maximum, minimum = 0) {
		return typeof value === "string" && [...value].length >= minimum && [...value].length <= maximum &&
			!/[\u0000-\u001F\u007F]/u.test(value);
	}

	function validCapabilities(value) {
		if (!Array.isArray(value) || value.length > capabilityOrder.length) return false;
		let previous = -1;
		for (const capability of value) {
			const index = capabilityOrder.indexOf(capability);
			if (index <= previous) return false;
			previous = index;
		}
		return true;
	}

	function validTemplate(value) {
		if (!exactObject(value, templateKeys) || !idPattern.test(value.id) || !validText(value.name, 80, 1) || value.name !== value.name.trim() ||
			typeof value.enforced !== "boolean" || !Number.isSafeInteger(value.revision) || value.revision < 1 ||
			!validText(value.maxTrustLease, 6) || !validText(value.maxSessionDuration, 6) || !validCapabilities(value.allowedCapabilities) ||
			typeof value.createdAt !== "string" || !Number.isFinite(Date.parse(value.createdAt)) ||
			typeof value.updatedAt !== "string" || !Number.isFinite(Date.parse(value.updatedAt)) || Date.parse(value.updatedAt) < Date.parse(value.createdAt)) return false;
		if (!value.enforced) return value.maxTrustLease === "" && value.maxSessionDuration === "" && value.allowedCapabilities.length === 0;
		return ["8h", "7d", "30d", "manual"].includes(value.maxTrustLease) &&
			["30m", "1h", "4h", "manual"].includes(value.maxSessionDuration) && value.allowedCapabilities.length > 0;
	}

	function validList(value) {
		if (!exactObject(value, "maxTemplates,schemaVersion,templates") || value.schemaVersion !== 1 || value.maxTemplates !== 32 ||
			!Array.isArray(value.templates) || value.templates.length > value.maxTemplates || !value.templates.every(validTemplate)) return false;
		const ids = new Set(value.templates.map(item => item.id));
		const names = new Set(value.templates.map(item => item.name.toLocaleLowerCase("zh-CN")));
		return ids.size === value.templates.length && names.size === value.templates.length;
	}

	function validMutation(value) {
		return exactObject(value, "schemaVersion,template") && value.schemaVersion === 1 && validTemplate(value.template);
	}

	function validDeletion(value, id, revision) {
		return exactObject(value, "deleted,id,revision,schemaVersion") && value.schemaVersion === 1 && value.deleted === true &&
			value.id === id && value.revision === revision;
	}

	function preset(value) {
		if (!validTemplate(value)) return null;
		return Object.freeze({
			enforced: value.enforced,
			maxTrustLease: value.maxTrustLease,
			maxSessionDuration: value.maxSessionDuration,
			allowedCapabilities: Object.freeze([...value.allowedCapabilities]),
		});
	}

	globalThis.OpenFieldPolicyTemplates = Object.freeze({ validTemplate, validList, validMutation, validDeletion, preset });
})();
