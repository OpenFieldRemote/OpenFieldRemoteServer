(function (root) {
	"use strict";

	const MAX_FILE_BYTES = 16 * 1024 * 1024;
	const MAX_INVENTORY_BYTES = 1024 * 1024;
	const MAX_ITEMS = 100000;
	const INCLUDED = Object.freeze([
		"server-sqlite-account-profile-and-security-metadata",
		"server-sqlite-authentication-record-history",
		"server-sqlite-account-lifecycle",
		"server-sqlite-subject-audit-activity",
		"server-sqlite-governance-relationships",
		"server-memory-login-sessions-and-native-scope",
	]);
	const EXCLUDED = Object.freeze([
		"secret-and-verifier-material",
		"audit-metadata-and-other-account-identifiers",
		"remote-desktop-clipboard-file-terminal-and-audio-content",
		"agent-viewer-browser-and-operating-system-local-files",
		"database-backups-logs-proxies-receivers-and-external-idp-copies",
		"deleted-or-expired-data-no-longer-present-in-current-sources",
	]);
	const SOURCES = new Set([
		"relay-provider-selection", "enrollment-token", "device-trust-policy", "team-invitation", "device-group",
		"device-group-membership", "direct-access-grant", "group-access-grant", "security-reset", "security-reset-approval",
		"oidc-subject-mapping", "team-policy-approval", "team-policy-template", "team-policy-rollout",
	]);
	const RELATIONS = new Set(["updater", "creator", "accepted-account", "preparer", "approver", "canceller", "applier", "scheduler"]);
	const ACTOR_RELATIONSHIPS = new Set(["self:creator", "other-account:creator", "self:preparer", "other-account:preparer", "self:approver", "other-account:approver", "self:canceller", "other-account:canceller"]);
	const verifiedExports = new WeakSet();
	const encoder = new TextEncoder();
	const decoder = new TextDecoder("utf-8", {fatal: true});

	function exactKeys(value, keys) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).join(",") === keys.join(","));
	}

	function canonicalJSON(value) {
		return JSON.stringify(value).replace(/[<>&\u2028\u2029]/gu, character => ({
			"<": "\\u003c", ">": "\\u003e", "&": "\\u0026", "\u2028": "\\u2028", "\u2029": "\\u2029",
		})[character]);
	}

	function equalBytes(left, right) {
		if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array) || left.length !== right.length) return false;
		let difference = 0;
		for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
		return difference === 0;
	}

	function validText(value, minimum, maximum) {
		return typeof value === "string" && value === value.trim() && [...value].length >= minimum && [...value].length <= maximum && !/\p{Cc}/u.test(value);
	}

	function validTime(value) {
		if (typeof value !== "string") return false;
		const match = /^(20\d\d|2[1-9]\d\d|3000)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.(\d{1,9}))?Z$/u.exec(value);
		if (!match) return false;
		const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
		const date = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
		return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day &&
			date.getUTCHours() === hour && date.getUTCMinutes() === minute && date.getUTCSeconds() === second;
	}

	function timeValue(value) { return Date.parse(value); }

	function validIPv4(value) {
		return /^(?:\d{1,3}\.){3}\d{1,3}$/u.test(value) && value.split(".").every(part => Number(part) <= 255 && String(Number(part)) === part);
	}

	function validIPv6(value) {
		if (typeof value !== "string" || !value.includes(":")) return false;
		let candidate = value;
		if (value.includes(".")) {
			const separator = value.lastIndexOf(":");
			if (separator < 0 || !validIPv4(value.slice(separator + 1))) return false;
			candidate = `${value.slice(0, separator)}:0:0`;
		}
		if (!/^[0-9A-Fa-f:]+$/u.test(candidate) || candidate.includes(":::") || (candidate.match(/::/gu) || []).length > 1) return false;
		const compressed = candidate.includes("::");
		const groups = candidate.split(":").filter(Boolean);
		if (groups.some(group => !/^[0-9A-Fa-f]{1,4}$/u.test(group))) return false;
		return compressed ? groups.length < 8 : groups.length === 8;
	}

	function validIP(value) {
		return typeof value === "string" && value.length >= 2 && value.length <= 45 && (validIPv4(value) || validIPv6(value));
	}

	function validReferenceDigest(value) { return typeof value === "string" && /^sha256-[A-Za-z0-9_-]{43}$/u.test(value); }
	function validHexDigest(value) { return typeof value === "string" && /^[0-9a-f]{64}$/u.test(value); }

	function decodeBase64URL(value, maximum) {
		if (typeof value !== "string" || value.length < 1 || value.length > Math.ceil(maximum / 3) * 4 || value.includes("=") || !/^[A-Za-z0-9_-]+$/u.test(value)) throw new Error("base64url");
		const binary = atob(value.replace(/-/gu, "+").replace(/_/gu, "/") + "=".repeat((4 - value.length % 4) % 4));
		const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
		if (bytes.length < 1 || bytes.length > maximum || encodeBase64URL(bytes) !== value) throw new Error("base64url");
		return bytes;
	}

	function encodeBase64URL(bytes) {
		let binary = "";
		for (let offset = 0; offset < bytes.length; offset += 0x8000) binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
		return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/gu, "");
	}

	async function sha256(bytes) {
		if (!root.crypto?.subtle) throw new Error("crypto-unavailable");
		return new Uint8Array(await root.crypto.subtle.digest("SHA-256", bytes));
	}

	function hex(bytes) { return Array.from(bytes, value => value.toString(16).padStart(2, "0")).join(""); }

	function validOrderedStrings(actual, expected) {
		return Array.isArray(actual) && actual.length === expected.length && actual.every((value, index) => value === expected[index]);
	}

	function validAuthentication(items) {
		if (!Array.isArray(items) || items.length > MAX_ITEMS) return false;
		let previous = "";
		for (const item of items) {
			const keys = item?.groupDigest == null
				? (item?.usedAt == null ? ["kind", "recordDigest", "createdAt"] : ["kind", "recordDigest", "createdAt", "usedAt"])
				: (item?.usedAt == null ? ["kind", "recordDigest", "groupDigest", "createdAt"] : ["kind", "recordDigest", "groupDigest", "createdAt", "usedAt"]);
			const order = `${item?.kind || ""}\u0000${item?.recordDigest || ""}`;
			if (!exactKeys(item, keys) || !["recovery-code", "webauthn-user"].includes(item.kind) || !validReferenceDigest(item.recordDigest) ||
				(item.kind === "recovery-code") !== validReferenceDigest(item.groupDigest) || !validTime(item.createdAt) ||
				item.usedAt != null && (!validTime(item.usedAt) || timeValue(item.usedAt) < timeValue(item.createdAt)) || previous && previous >= order) return false;
			previous = order;
		}
		return true;
	}

	function validLifecycle(items) {
		if (!Array.isArray(items) || items.length > MAX_ITEMS) return false;
		let previous = "";
		for (const item of items) {
			const keys = item?.completedAt == null
				? ["kind", "recordDigest", "state", "createdAt", "expiresAt", "actorRelationships"]
				: ["kind", "recordDigest", "state", "createdAt", "expiresAt", "completedAt", "actorRelationships"];
			const states = item?.kind === "security-reset" ? ["active", "consumed", "revoked", "expired"] : ["pending", "issued", "cancelled", "expired"];
			const order = `${item?.kind || ""}\u0000${item?.recordDigest || ""}`;
			if (!exactKeys(item, keys) || !["security-reset", "security-reset-approval"].includes(item.kind) || !states.includes(item.state) ||
				!validReferenceDigest(item.recordDigest) || !validTime(item.createdAt) || !validTime(item.expiresAt) || timeValue(item.expiresAt) <= timeValue(item.createdAt) ||
				item.completedAt != null && (!validTime(item.completedAt) || timeValue(item.completedAt) < timeValue(item.createdAt)) ||
				!Array.isArray(item.actorRelationships) || item.actorRelationships.length < 1 || item.actorRelationships.length > 3 ||
				item.actorRelationships.some((value, index) => !ACTOR_RELATIONSHIPS.has(value) || index > 0 && item.actorRelationships[index - 1] >= value) || previous && previous >= order) return false;
			previous = order;
		}
		return true;
	}

	function validAudit(items, highWater) {
		if (!Array.isArray(items) || items.length > MAX_ITEMS) return false;
		let previous = 0;
		for (const item of items) {
			const targetDigest = Object.hasOwn(item || {}, "targetDigest");
			const remoteIP = Object.hasOwn(item || {}, "remoteIp");
			const keys = ["sequence", "recordDigest", "occurredAt", "action", "outcome", "actorRelation", "targetType", "targetRelation", ...(targetDigest ? ["targetDigest"] : []), ...(remoteIP ? ["remoteIp"] : [])];
			if (!exactKeys(item, keys) || !Number.isSafeInteger(item.sequence) || item.sequence <= previous || item.sequence > highWater ||
				!validReferenceDigest(item.recordDigest) || !validTime(item.occurredAt) || !validText(item.action, 1, 160) || !validText(item.outcome, 1, 64) ||
				!["self", "other-account", "service"].includes(item.actorRelation) || !validText(item.targetType, 1, 80) ||
				!["self", "other-resource"].includes(item.targetRelation) || (item.targetRelation === "other-resource") !== validReferenceDigest(item.targetDigest) ||
				(item.actorRelation === "self") !== validIP(item.remoteIp)) return false;
			previous = item.sequence;
		}
		return true;
	}

	function validGovernance(items) {
		if (!Array.isArray(items) || items.length > MAX_ITEMS) return false;
		let previous = "";
		for (const item of items) {
			const keys = item?.state == null ? ["source", "recordDigest", "relation", "occurredAt"] : ["source", "recordDigest", "relation", "occurredAt", "state"];
			const order = `${item?.source || ""}\u0000${item?.recordDigest || ""}\u0000${item?.relation || ""}`;
			if (!exactKeys(item, keys) || !SOURCES.has(item.source) || !validReferenceDigest(item.recordDigest) || !RELATIONS.has(item.relation) ||
				!validTime(item.occurredAt) || item.state != null && !validText(item.state, 1, 64) || previous && previous >= order) return false;
			previous = order;
		}
		return true;
	}

	async function validate(bytes, headers, options = {}) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_FILE_BYTES) throw new Error("file-size");
		if ((headers?.get?.("Content-Type") || "") !== "application/vnd.openfield.account-data+json; version=2; charset=utf-8") throw new Error("content-type");
		const text = decoder.decode(bytes);
		let transport;
		try { transport = JSON.parse(text); } catch { throw new Error("transport-json"); }
		const keyID = transport?.signature?.keyId;
		const trustKeys = options.trustKeys;
		if (!(trustKeys instanceof Map) || trustKeys.size < 1 || typeof keyID !== "string" || !trustKeys.has(keyID)) throw new Error("signed-trust-required");
		const signedVerifier = root.OpenFieldTeamPolicyPlan?.verifyAuditSignedPayload;
		if (typeof signedVerifier !== "function") throw new Error("signed-verifier-unavailable");
		const signed = await signedVerifier(bytes, trustKeys.get(keyID));
		if (!signed || signed.signatureAlgorithm !== "Ed25519" || signed.signatureKeyId !== keyID || !equalBytes(signed.payloadBytes, encoder.encode(canonicalJSON(transport.payload)))) throw new Error("signed-binding");
		const archiveText = decoder.decode(signed.payloadBytes);
		let archive;
		try { archive = JSON.parse(archiveText); } catch { throw new Error("archive-json"); }
		const archiveKeys = ["format", "version", "profile", "generatedAt", "product", "schemaVersion", "auditHighWaterSequence", "inventoryEncoding", "inventorySha256", "inventory", "authenticationHistory", "lifecycle", "auditActivities", "governanceRelationships", "includedSources", "excludedSources"];
		if (canonicalJSON(archive) !== archiveText || !exactKeys(archive, archiveKeys) || archive.format !== "openfield-account-data-export" || archive.version !== 1 || archive.profile !== "server-data-subject-export-v1" ||
			!validTime(archive.generatedAt) || !exactKeys(archive.product, ["name", "version"]) || archive.product.name !== "OpenField Remote" || !validText(archive.product.version, 1, 64) ||
			!Number.isSafeInteger(archive.schemaVersion) || archive.schemaVersion < 1 || !Number.isSafeInteger(archive.auditHighWaterSequence) || archive.auditHighWaterSequence < 0 ||
			archive.inventoryEncoding !== "base64url-no-padding" || !validHexDigest(archive.inventorySha256) || !validOrderedStrings(archive.includedSources, INCLUDED) || !validOrderedStrings(archive.excludedSources, EXCLUDED) ||
			!validAuthentication(archive.authenticationHistory) || !validLifecycle(archive.lifecycle) || !validAudit(archive.auditActivities, archive.auditHighWaterSequence) || !validGovernance(archive.governanceRelationships)) throw new Error("archive-contract");
		const inventoryBytes = decodeBase64URL(archive.inventory, MAX_INVENTORY_BYTES);
		if (hex(await sha256(inventoryBytes)) !== archive.inventorySha256) throw new Error("inventory-digest");
		let inventoryEnvelope, inventoryPayload;
		try {
			inventoryEnvelope = JSON.parse(decoder.decode(inventoryBytes));
			inventoryPayload = JSON.parse(decoder.decode(decodeBase64URL(inventoryEnvelope.payload, 768 * 1024)));
		} catch { throw new Error("inventory-probe"); }
		const inventoryHeaders = {
			get(name) {
				const values = {
					"Content-Type": "application/vnd.openfield.account-inventory+json; version=2; charset=utf-8",
					"Content-Length": String(inventoryBytes.length),
					"Content-Digest": "",
					"X-OpenField-Account-Inventory-Sessions": String(inventoryPayload?.loginSessions?.length ?? -1),
					"X-OpenField-Account-Inventory-Native-Sessions": String((inventoryPayload?.loginSessions || []).filter(item => Object.hasOwn(item, "nativeScope")).length),
					"X-OpenField-Account-Inventory-Viewers": String(inventoryPayload?.viewerIdentities?.length ?? -1),
					"X-OpenField-Account-Inventory-Signed": "false",
					"X-OpenField-Account-Inventory-Signature-Key-Id": "",
				};
				return values[name] || "";
			},
		};
		const inventoryFileDigest = await sha256(inventoryBytes);
		let inventoryDigestBinary = "";
		for (const value of inventoryFileDigest) inventoryDigestBinary += String.fromCharCode(value);
		const originalGet = inventoryHeaders.get;
		inventoryHeaders.get = name => name === "Content-Digest" ? `sha-256=:${btoa(inventoryDigestBinary)}:` : originalGet(name);
		const inventoryValidator = root.OpenFieldAccountInventory;
		if (typeof inventoryValidator?.validate !== "function") throw new Error("inventory-verifier-unavailable");
		const inventory = await inventoryValidator.validate(inventoryBytes, inventoryHeaders);
		if (inventory.signed || inventory.envelope.version !== 2 || inventory.fileSha256 !== archive.inventorySha256 || inventory.envelope.generatedAt !== archive.generatedAt || inventory.envelope.product.version !== archive.product.version) throw new Error("inventory-binding");
		const fileDigest = await sha256(bytes);
		let fileDigestBinary = "";
		for (const value of fileDigest) fileDigestBinary += String.fromCharCode(value);
		const declaredLength = headers?.get?.("Content-Length") || "";
		if (declaredLength !== "" && declaredLength !== String(bytes.length) || (headers?.get?.("Content-Digest") || "") !== `sha-256=:${btoa(fileDigestBinary)}:` ||
			(headers?.get?.("X-OpenField-Account-Data-Signed") || "") !== "true" ||
			(headers?.get?.("X-OpenField-Account-Data-Signature-Key-Id") || "") !== keyID ||
			(headers?.get?.("X-OpenField-Account-Data-Audit-Activities") || "") !== String(archive.auditActivities.length) ||
			(headers?.get?.("X-OpenField-Account-Data-Governance-Relationships") || "") !== String(archive.governanceRelationships.length)) throw new Error("response-binding");
		const result = Object.freeze({bytes, archive, inventory, fileSha256: hex(fileDigest), archiveSha256: signed.payloadSha256, signatureKeyId: keyID});
		verifiedExports.add(result);
		return result;
	}

	async function encryptVerified(verified, passphrase) {
		if (!verifiedExports.has(verified) || typeof passphrase !== "string") throw new Error("verified-export-required");
		const passphraseBytes = encoder.encode(passphrase);
		if (passphraseBytes.length < 16 || passphraseBytes.length > 256 || decoder.decode(passphraseBytes) !== passphrase) {
			passphraseBytes.fill(0);
			throw new Error("encrypted-passphrase");
		}
		if (!root.crypto?.subtle || typeof root.crypto.getRandomValues !== "function") {
			passphraseBytes.fill(0);
			throw new Error("crypto-unavailable");
		}
		const salt = root.crypto.getRandomValues(new Uint8Array(16));
		const nonce = root.crypto.getRandomValues(new Uint8Array(12));
		const plaintextDigest = await sha256(verified.bytes);
		const header = {
			format: "openfield-account-data-encrypted", version: 1, canonical: "go-encoding-json-v1",
			kdf: {name: "PBKDF2-HMAC-SHA-256", iterations: 600000, salt: encodeBase64URL(salt), keyLength: 32},
			cipher: {name: "AES-256-GCM", nonce: encodeBase64URL(nonce), tagLength: 128},
			plaintext: {contentType: "application/vnd.openfield.account-data+json; version=2; charset=utf-8", encoding: "exact-signed-v2-response-bytes", size: verified.bytes.length, sha256: hex(plaintextDigest)},
		};
		try {
			const material = await root.crypto.subtle.importKey("raw", passphraseBytes, "PBKDF2", false, ["deriveKey"]);
			const key = await root.crypto.subtle.deriveKey({name: "PBKDF2", hash: "SHA-256", salt, iterations: 600000}, material, {name: "AES-GCM", length: 256}, false, ["encrypt"]);
			const ciphertext = new Uint8Array(await root.crypto.subtle.encrypt({name: "AES-GCM", iv: nonce, additionalData: encoder.encode(canonicalJSON(header)), tagLength: 128}, key, verified.bytes));
			const envelope = {...header, ciphertextEncoding: "base64url-no-padding", ciphertext: encodeBase64URL(ciphertext)};
			const bytes = encoder.encode(`${canonicalJSON(envelope)}\n`);
			return Object.freeze({bytes, fileSha256: hex(await sha256(bytes)), plaintextSha256: header.plaintext.sha256, signatureKeyId: verified.signatureKeyId});
		} finally {
			passphraseBytes.fill(0);
		}
	}

	const api = Object.freeze({validate, encryptVerified, includedSources: INCLUDED, excludedSources: EXCLUDED, maxFileBytes: MAX_FILE_BYTES});
	root.OpenFieldAccountData = api;
	if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
