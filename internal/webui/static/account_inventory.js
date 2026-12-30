(function (root) {
	"use strict";

	const MAX_FILE_BYTES = 1024 * 1024 + 2 * 1024;
	const MAX_PAYLOAD_BYTES = 768 * 1024;
	const EXCLUSIONS_V2 = Object.freeze([
		"password-verifier", "recovery-code-values", "totp-secret", "webauthn-credential-and-public-key",
		"oidc-subject-and-digest", "session-cookie", "viewer-public-and-private-key", "agent-identity-and-host-trust",
		"other-users", "device-directory-and-host-settings", "audit-events-and-remote-content",
		"native-session-token-hash-source-intent-device-object-and-handoff",
	]);
	const NATIVE_OPERATIONS_V2 = new Set([
		"account-status", "devices", "port-forward", "terminal", "wake-targets", "wake",
		"power-shutdown", "power-restart", "files-list", "file-get", "file-put",
		"directories-list", "directory-get", "directory-put",
	]);
	const encoder = new TextEncoder();
	const decoder = new TextDecoder("utf-8", { fatal: true });
	const verifiedSignedInventories = new WeakSet();
	const ENCRYPTED_FORMAT = "openfield-account-inventory-encrypted";
	const ENCRYPTED_VERSION = 1;
	const ENCRYPTED_CANONICAL = "go-encoding-json-v1";
	const ENCRYPTED_KDF_ITERATIONS = 600000;
	const ENCRYPTED_PLAINTEXT_TYPE = "application/vnd.openfield.account-inventory+json; version=3; charset=utf-8";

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

	function validText(value, min, max) {
		return typeof value === "string" && value === value.trim() && [...value].length >= min && [...value].length <= max && !/\p{Cc}/u.test(value);
	}

	function validID(value) {
		return typeof value === "string" && value.length >= 1 && value.length <= 128 && /^[A-Za-z0-9._-]+$/u.test(value);
	}

	function inventoryProfile(version) {
		if (version === 2) return "personal-security-inventory-v2";
		return "";
	}

	function timestampNanoseconds(value) {
		if (typeof value !== "string") return null;
		const match = /^(20\d\d|2[1-9]\d\d|3000)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.(\d{1,9}))?Z$/u.exec(value);
		if (!match) return null;
		const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
		const epochMilliseconds = Date.UTC(year, month - 1, day, hour, minute, second);
		const roundTrip = new Date(epochMilliseconds);
		if (roundTrip.getUTCFullYear() !== year || roundTrip.getUTCMonth() !== month - 1 || roundTrip.getUTCDate() !== day ||
			roundTrip.getUTCHours() !== hour || roundTrip.getUTCMinutes() !== minute || roundTrip.getUTCSeconds() !== second) return null;
		return BigInt(epochMilliseconds) * 1000000n + BigInt((match[7] || "").padEnd(9, "0"));
	}

	function validTime(value) {
		return timestampNanoseconds(value) !== null;
	}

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
		if (typeof value !== "string" || value.length < 2 || value.length > 45) return false;
		return validIPv4(value) || validIPv6(value);
	}

	function decodeBase64URL(value) {
		if (typeof value !== "string" || value.length < 1 || value.length > Math.ceil(MAX_PAYLOAD_BYTES / 3) * 4 || value.includes("=") || !/^[A-Za-z0-9_-]+$/u.test(value)) throw new Error("payload-encoding");
		const padded = value.replace(/-/gu, "+").replace(/_/gu, "/") + "=".repeat((4 - value.length % 4) % 4);
		const binary = atob(padded);
		const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
		let canonical = "";
		for (let offset = 0; offset < bytes.length; offset += 0x8000) canonical += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
		canonical = btoa(canonical).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/gu, "");
		if (bytes.length < 1 || bytes.length > MAX_PAYLOAD_BYTES || canonical !== value) throw new Error("payload-encoding");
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

	function hex(bytes) {
		return Array.from(bytes, value => value.toString(16).padStart(2, "0")).join("");
	}

	function validRecovery(value) {
		const keys = value?.generatedAt == null ? ["configured", "remaining"] : ["configured", "remaining", "generatedAt"];
		return exactKeys(value, keys) && typeof value.configured === "boolean" && Number.isSafeInteger(value.remaining) && value.remaining >= 0 && value.remaining <= 10 &&
			value.configured === (value.remaining > 0) && (!value.configured || validTime(value.generatedAt)) && (value.generatedAt == null || validTime(value.generatedAt));
	}

	function validTOTP(value) {
		if (exactKeys(value, ["configured"]) && value.configured === false) return true;
		const keys = value?.lastUsedAt == null ? ["configured", "algorithm", "digits", "periodSeconds", "enabledAt"] : ["configured", "algorithm", "digits", "periodSeconds", "enabledAt", "lastUsedAt"];
		return exactKeys(value, keys) && value.configured === true && value.algorithm === "SHA1" && value.digits === 6 && value.periodSeconds === 30 &&
			validTime(value.enabledAt) && (value.lastUsedAt == null || validTime(value.lastUsedAt) && timestampNanoseconds(value.lastUsedAt) >= timestampNanoseconds(value.enabledAt));
	}

	function validPasskeys(items) {
		if (!Array.isArray(items) || items.length > 16) return false;
		const seen = new Set();
		for (const item of items) {
			const keys = item?.lastUsedAt == null
				? ["id", "name", "rpId", "algorithm", "signCount", "transports", "backupEligible", "backupState", "createdAt"]
				: ["id", "name", "rpId", "algorithm", "signCount", "transports", "backupEligible", "backupState", "createdAt", "lastUsedAt"];
			if (!exactKeys(item, keys) || !validID(item.id) || seen.has(item.id) || !validText(item.name, 1, 160) || !validText(item.rpId, 1, 253) || item.rpId !== item.rpId.toLowerCase() || /[ /:@?#]/u.test(item.rpId) ||
				![-7, -8, -257].includes(item.algorithm) || !Number.isSafeInteger(item.signCount) || item.signCount < 0 || item.signCount > 0xffffffff ||
				!Array.isArray(item.transports) || item.transports.length > 6 || typeof item.backupEligible !== "boolean" || typeof item.backupState !== "boolean" || item.backupState && !item.backupEligible || !validTime(item.createdAt) ||
				item.lastUsedAt != null && (!validTime(item.lastUsedAt) || timestampNanoseconds(item.lastUsedAt) < timestampNanoseconds(item.createdAt))) return false;
			const transports = [...item.transports];
			if (transports.some(value => !["ble", "hybrid", "internal", "nfc", "smart-card", "usb"].includes(value)) || transports.some((value, index) => index > 0 && transports[index - 1] >= value)) return false;
			seen.add(item.id);
		}
		return items.every((item, index) => index === 0 || items[index - 1].id < item.id);
	}

	function validOIDC(items) {
		if (!Array.isArray(items) || items.length > 8) return false;
		const seen = new Set();
		for (const item of items) {
			if (!exactKeys(item, ["id", "subjectFingerprint", "createdAt"]) || !validID(item.id) || seen.has(item.id) || !validText(item.subjectFingerprint, 1, 128) || !validTime(item.createdAt)) return false;
			seen.add(item.id);
		}
		return items.every((item, index) => index === 0 || items[index - 1].id < item.id);
	}

	function validNativeScopeV2(value) {
		return exactKeys(value, ["version", "operation"]) && value.version === 1 && NATIVE_OPERATIONS_V2.has(value.operation);
	}

	function validSessions(items) {
		if (!Array.isArray(items) || items.length < 1 || items.length > 64) return false;
		const seen = new Set();
		let current = 0;
		for (const item of items) {
			const hasNativeScope = Object.prototype.hasOwnProperty.call(item || {}, "nativeScope");
			const keys = hasNativeScope
				? ["id", "name", "remoteIp", "createdAt", "lastSeenAt", "expiresAt", "current", "remoteConnections", "nativeScope"]
				: ["id", "name", "remoteIp", "createdAt", "lastSeenAt", "expiresAt", "current", "remoteConnections"];
			if (!exactKeys(item, keys) || hasNativeScope && !validNativeScopeV2(item.nativeScope) ||
				!validID(item.id) || seen.has(item.id) || !validText(item.name, 1, 160) || !validIP(item.remoteIp) || !validTime(item.createdAt) || !validTime(item.lastSeenAt) || !validTime(item.expiresAt) ||
				timestampNanoseconds(item.lastSeenAt) < timestampNanoseconds(item.createdAt) || timestampNanoseconds(item.expiresAt) <= timestampNanoseconds(item.createdAt) ||
				typeof item.current !== "boolean" || !Number.isSafeInteger(item.remoteConnections) || item.remoteConnections < 0 || item.remoteConnections > 4096) return false;
			if (item.current) current++;
			seen.add(item.id);
		}
		return current === 1 && items.every((item, index) => index === 0 || items[index - 1].id < item.id);
	}

	function validViewers(items) {
		if (!Array.isArray(items) || items.length > 4096) return false;
		const seen = new Set();
		for (const item of items) {
			const keys = item?.revokedAt == null ? ["id", "name", "keyFingerprint", "status", "createdAt", "lastSeenAt"] : ["id", "name", "keyFingerprint", "status", "createdAt", "lastSeenAt", "revokedAt"];
			if (!exactKeys(item, keys) || !validID(item.id) || seen.has(item.id) || !validText(item.name, 1, 160) || !validText(item.keyFingerprint, 1, 160) || !["active", "revoked"].includes(item.status) ||
				!validTime(item.createdAt) || !validTime(item.lastSeenAt) || timestampNanoseconds(item.lastSeenAt) < timestampNanoseconds(item.createdAt) ||
				item.status === "active" && item.revokedAt != null || item.status === "revoked" && (!validTime(item.revokedAt) || timestampNanoseconds(item.revokedAt) < timestampNanoseconds(item.createdAt))) return false;
			seen.add(item.id);
		}
		return items.every((item, index) => index === 0 || items[index - 1].id < item.id);
	}

	function validGrants(items, role) {
		if (!Array.isArray(items) || items.length > 4096) return false;
		const seen = new Set();
		for (const item of items) {
			if (!exactKeys(item, ["resourceId", "access"]) || !validID(item.resourceId) || seen.has(item.resourceId) || !["view", "control"].includes(item.access) || role === "auditor" && item.access !== "view") return false;
			seen.add(item.resourceId);
		}
		return items.every((item, index) => index === 0 || items[index - 1].resourceId < item.resourceId);
	}

	function validatePayload(payload) {
		const profile = inventoryProfile(payload?.version);
		const exclusions = payload?.version === 2 ? EXCLUSIONS_V2 : null;
		if (!exactKeys(payload, ["format", "version", "profile", "generatedAt", "instance", "account", "credentials", "loginSessions", "viewerIdentities", "authorization", "excluded"]) ||
			payload.format !== "openfield-account-security-inventory-payload" || !profile || payload.profile !== profile || !validTime(payload.generatedAt) ||
			!exactKeys(payload.instance, ["id", "name"]) || !validID(payload.instance.id) || !validText(payload.instance.name, 1, 160) ||
			!exactKeys(payload.account, ["id", "username", "displayName", "role", "createdAt", "updatedAt"]) || !validID(payload.account.id) || !validText(payload.account.username, 1, 80) || !validText(payload.account.displayName, 1, 160) ||
			!["owner", "admin", "member", "auditor"].includes(payload.account.role) || !validTime(payload.account.createdAt) || !validTime(payload.account.updatedAt) || timestampNanoseconds(payload.account.updatedAt) < timestampNanoseconds(payload.account.createdAt) ||
			!exactKeys(payload.credentials, ["passwordConfigured", "recoveryCodes", "totp", "passkeys", "oidcSubjects"]) || payload.credentials.passwordConfigured !== true ||
			!validRecovery(payload.credentials.recoveryCodes) || !validTOTP(payload.credentials.totp) || !validPasskeys(payload.credentials.passkeys) || !validOIDC(payload.credentials.oidcSubjects) ||
			!validSessions(payload.loginSessions) || !validViewers(payload.viewerIdentities) ||
			!exactKeys(payload.authorization, ["scopeMode", "directDevice", "deviceGroup"]) || !validGrants(payload.authorization.directDevice, payload.account.role) || !validGrants(payload.authorization.deviceGroup, payload.account.role) ||
			!Array.isArray(payload.excluded) || !exclusions || payload.excluded.length !== exclusions.length || payload.excluded.some((value, index) => value !== exclusions[index])) throw new Error("payload-contract");
		const roleWide = payload.account.role === "owner" || payload.account.role === "admin";
		if (roleWide && (payload.authorization.scopeMode !== "all-active-devices" || payload.authorization.directDevice.length || payload.authorization.deviceGroup.length) ||
			!roleWide && payload.authorization.scopeMode !== "explicit-grants") throw new Error("authorization-contract");
		return payload;
	}

	async function validate(bytes, headers, options = {}) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 128 || bytes.length > MAX_FILE_BYTES) throw new Error("file-size");
		const contentType = headers?.get?.("Content-Type") || "";
		const contentVersion = contentType === "application/vnd.openfield.account-inventory+json; version=2; charset=utf-8"
			? 2
			: (contentType === "application/vnd.openfield.account-inventory+json; version=3; charset=utf-8" ? 3 : 0);
		if (!contentVersion) throw new Error("content-type");
		if (options.trustKeys != null && (!(options.trustKeys instanceof Map) || options.trustKeys.size > 8)) throw new Error("signed-trust-set");
		if (contentVersion !== 3 && options.trustKeys?.size > 0) throw new Error("signed-version-required");
		const declaredLength = headers?.get?.("Content-Length") || "";
		if (!/^\d{3,7}$/u.test(declaredLength) || Number(declaredLength) !== bytes.length) throw new Error("content-length");
		const text = decoder.decode(bytes);
		let transport;
		try { transport = JSON.parse(text); } catch { throw new Error("envelope-json"); }
		let envelope = transport;
		let inventoryBytes = bytes;
		let signed = false;
		let signatureVerified = false;
		let signatureKeyId = "";
		let inventorySha256 = "";
		let expectedInventoryVersion = contentVersion;
		if (contentVersion === 3) {
			if (canonicalJSON(transport) + "\n" !== text || !exactKeys(transport, ["format", "version", "payload", "signature"]) ||
				transport.format !== "openfield-audit-signed-export" || transport.version !== 1 ||
				!exactKeys(transport.signature, ["algorithm", "keyId", "payload", "payloadSha256", "value"]) ||
				transport.signature.algorithm !== "Ed25519" || !/^ed25519-[A-Za-z0-9_-]{43}$/u.test(transport.signature.keyId) ||
				transport.signature.payload !== "exact UTF-8 bytes of payload JSON value" || !/^[0-9a-f]{64}$/u.test(transport.signature.payloadSha256)) throw new Error("signed-envelope-contract");
			const signatureBytes = decodeBase64URL(transport.signature.value);
			if (signatureBytes.length !== 64) throw new Error("signature-encoding");
			inventoryBytes = encoder.encode(canonicalJSON(transport.payload));
			inventorySha256 = hex(await sha256(inventoryBytes));
			if (inventorySha256 !== transport.signature.payloadSha256) throw new Error("signed-payload-digest");
			envelope = transport.payload;
			expectedInventoryVersion = 2;
			signed = true;
			signatureKeyId = transport.signature.keyId;
		} else if (canonicalJSON(transport) !== text) {
			throw new Error("envelope-canonical");
		}
		const profile = inventoryProfile(envelope?.version);
		if (canonicalJSON(envelope) !== decoder.decode(inventoryBytes) || !exactKeys(envelope, ["format", "version", "profile", "generatedAt", "product", "payloadEncoding", "algorithm", "canonical", "payloadSha256", "payload"]) ||
			envelope.format !== "openfield-account-security-inventory" || !profile || envelope.version !== expectedInventoryVersion || envelope.profile !== profile || !validTime(envelope.generatedAt) ||
			!exactKeys(envelope.product, ["name", "version"]) || envelope.product.name !== "OpenField Remote" || !validText(envelope.product.version, 1, 64) ||
			envelope.payloadEncoding !== "base64url-no-padding" || envelope.algorithm !== "SHA-256" || envelope.canonical !== "go-encoding-json-v1" || !/^[0-9a-f]{64}$/u.test(envelope.payloadSha256)) throw new Error("envelope-contract");
		const payloadBytes = decodeBase64URL(envelope.payload);
		if (hex(await sha256(payloadBytes)) !== envelope.payloadSha256) throw new Error("payload-digest");
		const payloadText = decoder.decode(payloadBytes);
		let payload;
		try { payload = JSON.parse(payloadText); } catch { throw new Error("payload-json"); }
		if (canonicalJSON(payload) !== payloadText) throw new Error("payload-canonical");
		validatePayload(payload);
		if (payload.version !== envelope.version || payload.profile !== envelope.profile) throw new Error("version-profile");
		if (payload.generatedAt !== envelope.generatedAt) throw new Error("generation-time");
		const fileDigest = await sha256(bytes);
		const declaredDigest = headers?.get?.("Content-Digest") || "";
		let fileDigestBinary = "";
		for (const value of fileDigest) fileDigestBinary += String.fromCharCode(value);
		if (declaredDigest !== `sha-256=:${btoa(fileDigestBinary)}:`) throw new Error("file-digest");
		const sessionCount = headers?.get?.("X-OpenField-Account-Inventory-Sessions") || "";
		const nativeSessionCount = headers?.get?.("X-OpenField-Account-Inventory-Native-Sessions") || "";
		const viewerCount = headers?.get?.("X-OpenField-Account-Inventory-Viewers") || "";
		const signedHeader = headers?.get?.("X-OpenField-Account-Inventory-Signed") || "";
		const signatureKeyHeader = headers?.get?.("X-OpenField-Account-Inventory-Signature-Key-Id") || "";
		const actualNativeSessions = payload.loginSessions.filter(item => Object.prototype.hasOwnProperty.call(item, "nativeScope")).length;
		if (sessionCount !== String(payload.loginSessions.length) || viewerCount !== String(payload.viewerIdentities.length) ||
			nativeSessionCount !== String(actualNativeSessions)) throw new Error("count-headers");
		if (signed && (signedHeader !== "true" || signatureKeyHeader !== signatureKeyId) ||
			!signed && !["", "false"].includes(signedHeader) || !signed && signatureKeyHeader !== "") throw new Error("signature-headers");
		if (signed && options.trustKeys != null) {
			if (options.trustKeys.size > 0) {
				const trustKey = options.trustKeys.get(signatureKeyId);
				if (!trustKey) throw new Error("signed-trust-key-mismatch");
				const signedPayloadVerifier = root.OpenFieldTeamPolicyPlan?.verifyAuditSignedPayload;
				if (typeof signedPayloadVerifier !== "function") throw new Error("signed-verifier-unavailable");
				const verified = await signedPayloadVerifier(bytes, trustKey);
				if (!verified || verified.signatureAlgorithm !== "Ed25519" || verified.signatureKeyId !== signatureKeyId ||
					verified.payloadSha256 !== inventorySha256 || verified.fileSha256 !== hex(fileDigest) ||
					!equalBytes(verified.payloadBytes, inventoryBytes)) throw new Error("signed-verification-binding");
				signatureVerified = true;
			}
		}
		const result = Object.freeze({
			bytes, envelope, payload, downloadVersion: contentVersion, nativeSessionCount: actualNativeSessions,
			fileSha256: hex(fileDigest), signed, signatureVerified, signatureTrusted: signatureVerified, signatureKeyId,
			inventorySha256: signed ? inventorySha256 : hex(fileDigest),
		});
		if (signed && signatureVerified && contentVersion === 3) verifiedSignedInventories.add(result);
		return result;
	}

	async function encryptVerified(verified, passphrase) {
		if (!verifiedSignedInventories.has(verified) || verified?.signed !== true || verified?.signatureVerified !== true || verified?.downloadVersion !== 3) throw new Error("encrypted-signed-trust-required");
		if (typeof passphrase !== "string") throw new Error("encrypted-passphrase");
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
			format: ENCRYPTED_FORMAT,
			version: ENCRYPTED_VERSION,
			canonical: ENCRYPTED_CANONICAL,
			kdf: {name: "PBKDF2-HMAC-SHA-256", iterations: ENCRYPTED_KDF_ITERATIONS, salt: encodeBase64URL(salt), keyLength: 32},
			cipher: {name: "AES-256-GCM", nonce: encodeBase64URL(nonce), tagLength: 128},
			plaintext: {contentType: ENCRYPTED_PLAINTEXT_TYPE, encoding: "exact-signed-v3-response-bytes", size: verified.bytes.length, sha256: hex(plaintextDigest)},
		};
		try {
			const material = await root.crypto.subtle.importKey("raw", passphraseBytes, "PBKDF2", false, ["deriveKey"]);
			const key = await root.crypto.subtle.deriveKey(
				{name: "PBKDF2", hash: "SHA-256", salt, iterations: ENCRYPTED_KDF_ITERATIONS},
				material,
				{name: "AES-GCM", length: 256},
				false,
				["encrypt"],
			);
			const aad = encoder.encode(canonicalJSON(header));
			const ciphertext = new Uint8Array(await root.crypto.subtle.encrypt(
				{name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128},
				key,
				verified.bytes,
			));
			const envelope = {...header, ciphertextEncoding: "base64url-no-padding", ciphertext: encodeBase64URL(ciphertext)};
			const bytes = encoder.encode(`${canonicalJSON(envelope)}\n`);
			return Object.freeze({
				bytes,
				format: ENCRYPTED_FORMAT,
				version: ENCRYPTED_VERSION,
				fileSha256: hex(await sha256(bytes)),
				plaintextSha256: header.plaintext.sha256,
				plaintextSize: verified.bytes.length,
				signatureKeyId: verified.signatureKeyId,
			});
		} finally {
			passphraseBytes.fill(0);
		}
	}

	const api = Object.freeze({ validate, encryptVerified, validatePayload, exclusionsV2: EXCLUSIONS_V2, maxFileBytes: MAX_FILE_BYTES });
	root.OpenFieldAccountInventory = api;
	if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
