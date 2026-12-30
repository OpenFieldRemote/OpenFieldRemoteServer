(function (root) {
	"use strict";

	const MAX_BYTES = 512 * 1024;
	const MAX_SIGNATURE_BYTES = 16 * 1024;
	const MAX_APPROVAL_RECEIPT_BYTES = 64 * 1024;
	const MAX_AUDIT_TRUST_KEY_BYTES = 4096;
	const MAX_AUDIT_TRUST_BUNDLE_BYTES = 32 * 1024;
	const MAX_AUDIT_TRUST_KEYS = 8;
	const MAX_AUDIT_SIGNED_EVIDENCE_BYTES = 2 * 1024 * 1024;
	const MIN_SIGNATURE_TTL_MS = 5 * 60 * 1000;
	const MAX_SIGNATURE_TTL_MS = 24 * 60 * 60 * 1000;
	const MAX_POLICIES = 1000;
	const MEDIA_TYPE = "application/vnd.openfield.team-host-policy-plan+json; version=1; charset=utf-8";
	const APPROVAL_RECEIPT_MEDIA_TYPE = "application/vnd.openfield.team-host-policy-plan-approval-receipt-signed+json; version=1; charset=utf-8";
	const ROLLOUT_RECEIPT_MEDIA_TYPE = "application/vnd.openfield.team-host-policy-rollout-transition-receipt-signed+json; version=1; charset=utf-8";
	const SECURITY_RESET_APPROVAL_RECEIPT_MEDIA_TYPE = "application/vnd.openfield.account-security-reset-approval-receipt-signed+json; version=1; charset=utf-8";
	const ACCOUNT_ERASURE_RECEIPT_MEDIA_TYPE = "application/vnd.openfield.account-erasure-receipt-signed+json; version=1; charset=utf-8";
	const CAPABILITIES = Object.freeze(["screen", "control", "clipboard", "files", "terminal", "ports", "audio", "wake", "power"]);
	const encoder = new TextEncoder();
	const decoder = new TextDecoder("utf-8", { fatal: true });
	const auditTrustKeyBytes = new WeakMap();

	function exactKeys(value, keys) {
		return Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).join(",") === keys.join(","));
	}

	function validIdentifier(value) {
		return typeof value === "string" && value.length > 0 && [...value].length <= 128 && value === value.trim() &&
		decoder.decode(encoder.encode(value)) === value &&
		!/[\p{Cc}\u202a\u202b\u202d\u202e\u2066\u2067\u2068\u2069]/u.test(value);
	}

	function canonicalJSON(value) {
		return JSON.stringify(value).replace(/[<>&\u2028\u2029]/gu, character => ({
			"<": "\\u003c", ">": "\\u003e", "&": "\\u0026", "\u2028": "\\u2028", "\u2029": "\\u2029",
		})[character]);
	}

	async function sha256(bytes) {
		if (!root.crypto?.subtle) throw new Error("crypto-unavailable");
		return new Uint8Array(await root.crypto.subtle.digest("SHA-256", bytes));
	}

	function hex(bytes) {
		return Array.from(bytes, value => value.toString(16).padStart(2, "0")).join("");
	}

	function base64Digest(bytes) {
		let binary = "";
		for (const value of bytes) binary += String.fromCharCode(value);
		return btoa(binary);
	}

	function encodeBase64URL(bytes) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_BYTES) throw new Error("file-size");
		let binary = "";
		for (let offset = 0; offset < bytes.length; offset += 0x8000) binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
		return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/gu, "");
	}

	function decodeCanonicalBase64URLBytes(value, size) {
		if (typeof value !== "string" || value.includes("=") || !/^[A-Za-z0-9_-]+$/u.test(value)) return null;
		try {
			const padded = value.replace(/-/gu, "+").replace(/_/gu, "/") + "=".repeat((4 - value.length % 4) % 4);
			const binary = atob(padded);
			if (binary.length !== size) return null;
			const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
			return encodeBase64URL(bytes) === value ? bytes : null;
		} catch {
			return null;
		}
	}

	function canonicalBase64URLBytes(value, size) {
		return decodeCanonicalBase64URLBytes(value, size) != null;
	}

	function canonicalSecondTimestamp(value) {
		return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u.test(value) && Number.isFinite(Date.parse(value));
	}

	function canonicalGoTimestamp(value) {
		return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/u.test(value) && Number.isFinite(Date.parse(value));
	}

	async function parseAuditTrustKey(bytes) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_AUDIT_TRUST_KEY_BYTES) throw new Error("audit-trust-key-size");
		const text = decoder.decode(bytes);
		let document;
		try { document = JSON.parse(text); } catch { throw new Error("audit-trust-key-json"); }
		if (canonicalJSON(document) + "\n" !== text || !exactKeys(document, ["format", "version", "algorithm", "keyId", "createdAt", "publicKey"]) ||
			document.format !== "openfield-audit-trust-key" || document.version !== 1 || document.algorithm !== "Ed25519" ||
			!validApprovalReceiptKeyID(document.keyId) || !canonicalGoTimestamp(document.createdAt)) throw new Error("audit-trust-key-contract");
		const publicKey = decodeCanonicalBase64URLBytes(document.publicKey, 32);
		if (!publicKey) throw new Error("audit-trust-key-public-key");
		const domain = encoder.encode("openfield-audit-ed25519-key-v1\u0000");
		const input = new Uint8Array(domain.length + publicKey.length);
		input.set(domain);
		input.set(publicKey, domain.length);
		const expectedKeyID = `ed25519-${encodeBase64URL(await sha256(input))}`;
		if (document.keyId !== expectedKeyID) throw new Error("audit-trust-key-id");
		const trustKey = Object.freeze({
			format: document.format, version: document.version, algorithm: document.algorithm,
			keyId: document.keyId, createdAt: document.createdAt,
		});
		auditTrustKeyBytes.set(trustKey, publicKey);
		return trustKey;
	}

	function auditTrustKeyDocument(trustKey) {
		const publicKey = auditTrustKeyBytes.get(trustKey);
		if (!publicKey || !trustKey || trustKey.format !== "openfield-audit-trust-key" || trustKey.version !== 1 ||
			trustKey.algorithm !== "Ed25519" || !validApprovalReceiptKeyID(trustKey.keyId) || !canonicalGoTimestamp(trustKey.createdAt)) {
			throw new Error("audit-trust-key-handle");
		}
		return {
			format: trustKey.format, version: trustKey.version, algorithm: trustKey.algorithm,
			keyId: trustKey.keyId, createdAt: trustKey.createdAt, publicKey: encodeBase64URL(publicKey),
		};
	}

	async function auditTrustKeySetID(trustKeys) {
		if (!Array.isArray(trustKeys) || trustKeys.length < 1 || trustKeys.length > MAX_AUDIT_TRUST_KEYS) throw new Error("audit-trust-key-set-count");
		const sorted = [...trustKeys].sort((left, right) => left.keyId < right.keyId ? -1 : left.keyId > right.keyId ? 1 : 0);
		for (let index = 1; index < sorted.length; index += 1) {
			if (sorted[index - 1].keyId === sorted[index].keyId) throw new Error("audit-trust-key-set-duplicate");
		}
		const keyDocuments = sorted.map(auditTrustKeyDocument);
		const domain = encoder.encode("openfield-audit-trust-bundle-v1\u0000");
		const body = encoder.encode(canonicalJSON(keyDocuments));
		const input = new Uint8Array(domain.length + body.length);
		input.set(domain);
		input.set(body, domain.length);
		return `sha256-${encodeBase64URL(await sha256(input))}`;
	}

	async function auditTrustKeySetDiff(currentTrustKeys, candidateTrustKeys) {
		if (!Array.isArray(currentTrustKeys) || currentTrustKeys.length > MAX_AUDIT_TRUST_KEYS ||
			!Array.isArray(candidateTrustKeys) || candidateTrustKeys.length < 1 || candidateTrustKeys.length > MAX_AUDIT_TRUST_KEYS) {
			throw new Error("audit-trust-key-diff-count");
		}
		const currentKeySetId = currentTrustKeys.length ? await auditTrustKeySetID(currentTrustKeys) : "";
		const candidateKeySetId = await auditTrustKeySetID(candidateTrustKeys);
		const currentIDs = [...currentTrustKeys].map(auditTrustKeyDocument).map(key => key.keyId).sort();
		const candidateIDs = [...candidateTrustKeys].map(auditTrustKeyDocument).map(key => key.keyId).sort();
		const currentSet = new Set(currentIDs);
		const candidateSet = new Set(candidateIDs);
		return Object.freeze({
			currentKeySetId, candidateKeySetId, changed: currentKeySetId !== candidateKeySetId,
			addedKeyIds: Object.freeze(candidateIDs.filter(keyID => !currentSet.has(keyID))),
			retainedKeyIds: Object.freeze(candidateIDs.filter(keyID => currentSet.has(keyID))),
			removedKeyIds: Object.freeze(currentIDs.filter(keyID => !candidateSet.has(keyID))),
		});
	}

	async function parseAuditTrustBundle(bytes) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_AUDIT_TRUST_BUNDLE_BYTES) throw new Error("audit-trust-bundle-size");
		const text = decoder.decode(bytes);
		let document;
		try { document = JSON.parse(text); } catch { throw new Error("audit-trust-bundle-json"); }
		if (canonicalJSON(document) + "\n" !== text || !exactKeys(document, ["format", "version", "algorithm", "keySetId", "keys"]) ||
			document.format !== "openfield-audit-trust-bundle" || document.version !== 1 || document.algorithm !== "Ed25519" ||
			typeof document.keySetId !== "string" || !document.keySetId.startsWith("sha256-") ||
			!canonicalBase64URLBytes(document.keySetId.slice(7), 32) || !Array.isArray(document.keys) ||
			document.keys.length < 1 || document.keys.length > MAX_AUDIT_TRUST_KEYS) throw new Error("audit-trust-bundle-contract");
		const keys = [];
		let previous = "";
		for (const keyDocument of document.keys) {
			const key = await parseAuditTrustKey(encoder.encode(canonicalJSON(keyDocument) + "\n"));
			if (previous && key.keyId <= previous) throw new Error("audit-trust-bundle-order");
			previous = key.keyId;
			keys.push(key);
		}
		const expectedKeySetID = await auditTrustKeySetID(keys);
		if (document.keySetId !== expectedKeySetID) throw new Error("audit-trust-bundle-key-set-id");
		return Object.freeze({
			format: document.format, version: document.version, algorithm: document.algorithm,
			keySetId: document.keySetId, keys: Object.freeze(keys),
		});
	}

	async function parseAuditTrustMaterial(bytes) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_AUDIT_TRUST_BUNDLE_BYTES) throw new Error("audit-trust-material-size");
		let header;
		try { header = JSON.parse(decoder.decode(bytes)); } catch { throw new Error("audit-trust-material-json"); }
		if (header?.format === "openfield-audit-trust-key") {
			const key = await parseAuditTrustKey(bytes);
			return Object.freeze({sourceFormat: header.format, keySetId: await auditTrustKeySetID([key]), keys: Object.freeze([key])});
		}
		if (header?.format === "openfield-audit-trust-bundle") {
			const bundle = await parseAuditTrustBundle(bytes);
			return Object.freeze({sourceFormat: bundle.format, keySetId: bundle.keySetId, keys: bundle.keys});
		}
		throw new Error("audit-trust-material-format");
	}

	function receiptSignatureMessage(domain, payloadBytes) {
		const prefix = encoder.encode(`${domain}\u0000`);
		const result = new Uint8Array(prefix.length + 8 + payloadBytes.length);
		result.set(prefix);
		new DataView(result.buffer).setUint32(prefix.length + 4, payloadBytes.length, false);
		result.set(payloadBytes, prefix.length + 8);
		return result;
	}

	function auditSignedEvidenceMessage(payloadBytes) {
		const prefix = encoder.encode("openfield-audit-signed-export-v1\u0000");
		const result = new Uint8Array(prefix.length + 8 + payloadBytes.length);
		result.set(prefix);
		new DataView(result.buffer).setUint32(prefix.length + 4, payloadBytes.length, false);
		result.set(payloadBytes, prefix.length + 8);
		return result;
	}

	// This authenticates only the generic evidence envelope. The caller must
	// still apply a strict, domain-specific reader to the returned payload bytes.
	async function verifyAuditSignedPayload(bytes, trustKey) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_AUDIT_SIGNED_EVIDENCE_BYTES) throw new Error("audit-signed-evidence-size");
		const text = decoder.decode(bytes);
		let envelope;
		try { envelope = JSON.parse(text); } catch { throw new Error("audit-signed-evidence-json"); }
		if (canonicalJSON(envelope) + "\n" !== text || !exactKeys(envelope, ["format", "version", "payload", "signature"]) ||
			envelope.format !== "openfield-audit-signed-export" || envelope.version !== 1 ||
			!exactKeys(envelope.signature, ["algorithm", "keyId", "payload", "payloadSha256", "value"]) ||
			envelope.signature.algorithm !== "Ed25519" || !validApprovalReceiptKeyID(envelope.signature.keyId) ||
			envelope.signature.payload !== "exact UTF-8 bytes of payload JSON value" ||
			!/^[0-9a-f]{64}$/u.test(envelope.signature.payloadSha256 || "")) throw new Error("audit-signed-evidence-contract");
		const payloadBytes = encoder.encode(canonicalJSON(envelope.payload));
		if (hex(await sha256(payloadBytes)) !== envelope.signature.payloadSha256) throw new Error("audit-signed-evidence-payload-digest");
		const publicKeyBytes = auditTrustKeyBytes.get(trustKey);
		if (!publicKeyBytes || trustKey?.keyId !== envelope.signature.keyId) throw new Error("audit-signed-evidence-trust-key-mismatch");
		const signature = decodeCanonicalBase64URLBytes(envelope.signature.value, 64);
		if (!signature) throw new Error("audit-signed-evidence-signature");
		let publicKey;
		try { publicKey = await root.crypto.subtle.importKey("raw", publicKeyBytes, "Ed25519", false, ["verify"]); }
		catch { throw new Error("audit-signed-evidence-ed25519-unavailable"); }
		if (!await root.crypto.subtle.verify("Ed25519", publicKey, signature, auditSignedEvidenceMessage(payloadBytes))) {
			throw new Error("audit-signed-evidence-signature-verification");
		}
		return Object.freeze({
			payloadBytes, fileSha256: hex(await sha256(bytes)), payloadSha256: envelope.signature.payloadSha256,
			signatureAlgorithm: envelope.signature.algorithm, signatureKeyId: envelope.signature.keyId,
		});
	}

	async function verifyReceiptWithTrust(envelope, payloadBytes, trustKey, domain) {
		if (trustKey == null) return false;
		const publicKeyBytes = auditTrustKeyBytes.get(trustKey);
		if (!publicKeyBytes || trustKey.keyId !== envelope.signature.keyId) throw new Error("approval-receipt-trust-key-mismatch");
		const signature = decodeCanonicalBase64URLBytes(envelope.signature.value, 64);
		if (!signature) throw new Error("approval-receipt-signature");
		let publicKey;
		try { publicKey = await root.crypto.subtle.importKey("raw", publicKeyBytes, "Ed25519", false, ["verify"]); }
		catch { throw new Error("approval-receipt-ed25519-unavailable"); }
		if (!await root.crypto.subtle.verify("Ed25519", publicKey, signature, receiptSignatureMessage(domain, payloadBytes))) {
			throw new Error("approval-receipt-signature-verification");
		}
		return true;
	}

	async function revisionDigest(revisions) {
		if (!Array.isArray(revisions) || revisions.length < 1 || revisions.length > MAX_POLICIES) throw new Error("revision-count");
		let previous = "";
		for (const revision of revisions) {
			if (!exactKeys(revision, ["deviceId", "expectedRevision"]) || !validIdentifier(revision.deviceId) ||
				(previous && revision.deviceId <= previous) || !Number.isSafeInteger(revision.expectedRevision) || revision.expectedRevision < 1) throw new Error("revision-contract");
			previous = revision.deviceId;
		}
		const prefix = encoder.encode("openfield-team-host-policy-plan-revisions-v1\u0000");
		const body = encoder.encode(canonicalJSON(revisions));
		const bound = new Uint8Array(prefix.length + body.length);
		bound.set(prefix);
		bound.set(body, prefix.length);
		return hex(await sha256(bound));
	}

	function validCapabilities(values) {
		if (!Array.isArray(values) || values.length < 1 || values.length > CAPABILITIES.length) return false;
		const canonical = CAPABILITIES.filter(capability => values.includes(capability));
		if (canonical.length !== values.length || canonical.some((value, index) => value !== values[index])) return false;
		const selected = new Set(values);
		return selected.has("screen") || (!selected.has("control") && !selected.has("clipboard") && !selected.has("audio") &&
			(selected.has("files") || selected.has("terminal") || selected.has("ports") || selected.has("wake") || selected.has("power")));
	}

	function validatePolicies(policies) {
		if (!Array.isArray(policies) || policies.length < 1 || policies.length > MAX_POLICIES) throw new Error("policy-count");
		let previous = "";
		for (const policy of policies) {
			if (!exactKeys(policy, ["deviceId", "enforced", "maxTrustLease", "maxSessionDuration", "allowedCapabilities"]) ||
				!validIdentifier(policy.deviceId) || previous && policy.deviceId <= previous || typeof policy.enforced !== "boolean" ||
				typeof policy.maxTrustLease !== "string" || typeof policy.maxSessionDuration !== "string" || !Array.isArray(policy.allowedCapabilities)) throw new Error("policy-contract");
			if (policy.enforced) {
				if (!["8h", "7d", "30d", "manual"].includes(policy.maxTrustLease) || !["30m", "1h", "4h", "manual"].includes(policy.maxSessionDuration) ||
					!validCapabilities(policy.allowedCapabilities)) throw new Error("policy-ceiling");
			} else if (policy.maxTrustLease !== "" || policy.maxSessionDuration !== "" || policy.allowedCapabilities.length !== 0) {
				throw new Error("removed-policy");
			}
			previous = policy.deviceId;
		}
		return policies;
	}

	async function verify(bytes, options = {}) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_BYTES) throw new Error("file-size");
		const text = decoder.decode(bytes);
		let document;
		try { document = JSON.parse(text); } catch { throw new Error("document-json"); }
		if (canonicalJSON(document) !== text || !exactKeys(document, ["format", "version", "canonical", "scope", "instanceId", "policies", "policiesSha256"]) ||
			document.format !== "openfield-team-host-policy-plan" || document.version !== 1 || document.canonical !== "go-encoding-json-v1" ||
			document.scope !== "selected-devices" || !validIdentifier(document.instanceId) || !/^[0-9a-f]{64}$/u.test(document.policiesSha256)) throw new Error("document-contract");
		validatePolicies(document.policies);
		const policiesBytes = encoder.encode(canonicalJSON(document.policies));
		if (hex(await sha256(policiesBytes)) !== document.policiesSha256) throw new Error("policies-digest");
		const fileDigest = await sha256(bytes);
		const fileSha256 = hex(fileDigest);
		if (options.expectedDigest != null && (!/^[0-9a-f]{64}$/u.test(options.expectedDigest) || options.expectedDigest !== fileSha256)) throw new Error("file-digest");
		const headers = options.headers;
		if (headers) {
			if ((headers.get("Content-Type") || "") !== MEDIA_TYPE || (headers.get("Content-Length") || "") !== String(bytes.length) ||
				(headers.get("Content-Digest") || "") !== `sha-256=:${base64Digest(fileDigest)}:`) throw new Error("response-headers");
		}
		const instanceDigest = await sha256(encoder.encode(`openfield-team-host-policy-plan-instance-v1\u0000${document.instanceId}`));
		const enforcedCount = document.policies.filter(policy => policy.enforced).length;
		return Object.freeze({
			bytes, document, fileSha256, instanceDigest: hex(instanceDigest), targetCount: document.policies.length,
			enforcedCount, removedCount: document.policies.length - enforcedCount, policiesSha256: document.policiesSha256,
		});
	}

	async function verifySignature(bytes, plan) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_SIGNATURE_BYTES || !plan) throw new Error("signature-size");
		const text = decoder.decode(bytes);
		let envelope;
		try { envelope = JSON.parse(text); } catch { throw new Error("signature-json"); }
		if (canonicalJSON(envelope) + "\n" !== text || !exactKeys(envelope, ["format", "version", "payload", "signature"]) ||
			envelope.format !== "openfield-team-host-policy-plan-signature" || envelope.version !== 1 ||
			!exactKeys(envelope.payload, ["format", "version", "fileSha256", "policiesSha256", "instanceDigest", "targetCount", "signedAt", "expiresAt"]) ||
			envelope.payload.format !== "openfield-team-host-policy-plan-signature-statement" || envelope.payload.version !== 1 ||
			envelope.payload.fileSha256 !== plan.fileSha256 || envelope.payload.policiesSha256 !== plan.policiesSha256 ||
			envelope.payload.instanceDigest !== plan.instanceDigest || envelope.payload.targetCount !== plan.targetCount ||
			!canonicalSecondTimestamp(envelope.payload.signedAt) || !canonicalSecondTimestamp(envelope.payload.expiresAt) ||
			!exactKeys(envelope.signature, ["algorithm", "keyId", "payload", "payloadSha256", "value"]) ||
			envelope.signature.algorithm !== "Ed25519" || !envelope.signature.keyId.startsWith("ed25519-") ||
			!canonicalBase64URLBytes(envelope.signature.keyId.slice(8), 32) ||
			envelope.signature.payload !== "exact compact JSON bytes of team Host policy plan signature statement" ||
			!/^[0-9a-f]{64}$/u.test(envelope.signature.payloadSha256) || !canonicalBase64URLBytes(envelope.signature.value, 64)) throw new Error("signature-contract");
		const signedAt = Date.parse(envelope.payload.signedAt), expiresAt = Date.parse(envelope.payload.expiresAt);
		if (expiresAt - signedAt < MIN_SIGNATURE_TTL_MS || expiresAt - signedAt > MAX_SIGNATURE_TTL_MS) throw new Error("signature-lifetime");
		const payloadBytes = encoder.encode(canonicalJSON(envelope.payload));
		if (hex(await sha256(payloadBytes)) !== envelope.signature.payloadSha256) throw new Error("signature-payload-digest");
		return Object.freeze({
			signatureSha256: hex(await sha256(bytes)), signingKeyId: envelope.signature.keyId,
			signedAt: envelope.payload.signedAt, expiresAt: envelope.payload.expiresAt,
			fileSha256: envelope.payload.fileSha256, policiesSha256: envelope.payload.policiesSha256,
			instanceDigest: envelope.payload.instanceDigest, targetCount: envelope.payload.targetCount,
		});
	}

	async function verifyApprovalReceipt(bytes, options = {}) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_APPROVAL_RECEIPT_BYTES) throw new Error("approval-receipt-size");
		const text = decoder.decode(bytes);
		let envelope;
		try { envelope = JSON.parse(text); } catch { throw new Error("approval-receipt-json"); }
		if (canonicalJSON(envelope) + "\n" !== text || !exactKeys(envelope, ["format", "version", "payload", "signature"]) ||
			envelope.format !== "openfield-team-host-policy-plan-approval-receipt-signed" || envelope.version !== 1 ||
			!exactKeys(envelope.payload, envelope.payload?.planSignature == null
				? ["format", "version", "instanceDigest", "approvalId", "status", "plan", "authorization"]
				: ["format", "version", "instanceDigest", "approvalId", "status", "plan", "authorization", "planSignature"]) ||
			envelope.payload.format !== "openfield-team-host-policy-plan-approval-receipt" || envelope.payload.version !== 1 ||
			!/^[0-9a-f]{64}$/u.test(envelope.payload.instanceDigest || "") || !/^policy-approval-[A-Za-z0-9_-]{16}$/u.test(envelope.payload.approvalId || "") ||
			envelope.payload.status !== "applied" || !exactKeys(envelope.payload.plan, ["fileSha256", "policiesSha256", "revisionsSha256", "targetCount"]) ||
			![envelope.payload.plan.fileSha256, envelope.payload.plan.policiesSha256, envelope.payload.plan.revisionsSha256].every(value => /^[0-9a-f]{64}$/u.test(value || "")) ||
			!Number.isSafeInteger(envelope.payload.plan.targetCount) || envelope.payload.plan.targetCount < 1 || envelope.payload.plan.targetCount > MAX_POLICIES ||
			!exactKeys(envelope.payload.authorization, ["preparedActorDigest", "preparedAt", "expiresAt", "approvedActorDigest", "approvedAt", "appliedActorDigest", "appliedAt"]) ||
			![envelope.payload.authorization.preparedActorDigest, envelope.payload.authorization.approvedActorDigest, envelope.payload.authorization.appliedActorDigest].every(value => /^[0-9a-f]{64}$/u.test(value || "")) ||
			envelope.payload.authorization.preparedActorDigest === envelope.payload.authorization.approvedActorDigest ||
			![envelope.payload.authorization.preparedAt, envelope.payload.authorization.expiresAt, envelope.payload.authorization.approvedAt, envelope.payload.authorization.appliedAt].every(canonicalSecondTimestamp) ||
			!exactKeys(envelope.signature, ["algorithm", "keyId", "payload", "payloadSha256", "value"]) || envelope.signature.algorithm !== "Ed25519" ||
			!validApprovalReceiptKeyID(envelope.signature.keyId) || envelope.signature.payload !== "exact compact JSON bytes of team Host policy plan approval receipt" ||
			!/^[0-9a-f]{64}$/u.test(envelope.signature.payloadSha256 || "") || !canonicalBase64URLBytes(envelope.signature.value, 64)) throw new Error("approval-receipt-contract");
		const authorization = envelope.payload.authorization;
		const preparedAt = Date.parse(authorization.preparedAt), expiresAt = Date.parse(authorization.expiresAt);
		const approvedAt = Date.parse(authorization.approvedAt), appliedAt = Date.parse(authorization.appliedAt);
		if (expiresAt <= preparedAt || approvedAt < preparedAt || approvedAt > expiresAt || appliedAt < approvedAt || appliedAt > expiresAt) throw new Error("approval-receipt-authorization");
		if (envelope.payload.planSignature != null && (!exactKeys(envelope.payload.planSignature, ["fileSha256", "keyId", "expiresAt"]) ||
			!/^[0-9a-f]{64}$/u.test(envelope.payload.planSignature.fileSha256 || "") || !validApprovalReceiptKeyID(envelope.payload.planSignature.keyId) ||
			!canonicalSecondTimestamp(envelope.payload.planSignature.expiresAt) || Date.parse(envelope.payload.planSignature.expiresAt) < expiresAt)) throw new Error("approval-receipt-plan-signature");
		const payloadBytes = encoder.encode(canonicalJSON(envelope.payload));
		if (hex(await sha256(payloadBytes)) !== envelope.signature.payloadSha256) throw new Error("approval-receipt-payload-digest");
		const signatureTrusted = await verifyReceiptWithTrust(envelope, payloadBytes, options.trustKey, "openfield-team-host-policy-plan-approval-receipt-v1");
		const fileDigest = await sha256(bytes);
		const fileSha256 = hex(fileDigest);
		if (options.expectedDigest != null && (!/^[0-9a-f]{64}$/u.test(options.expectedDigest) || options.expectedDigest !== fileSha256)) throw new Error("approval-receipt-file-digest");
		const headers = options.headers;
		if (headers && ((headers.get("Content-Type") || "") !== APPROVAL_RECEIPT_MEDIA_TYPE ||
			(headers.get("Content-Length") || "") !== String(bytes.length) || (headers.get("Content-Digest") || "") !== `sha-256=:${base64Digest(fileDigest)}:` ||
			(headers.get("X-OpenField-Approval-Id") || "") !== envelope.payload.approvalId ||
			(headers.get("X-OpenField-Approval-Receipt-Key-Id") || "") !== envelope.signature.keyId)) throw new Error("approval-receipt-response-headers");
		return Object.freeze({
			approvalId: envelope.payload.approvalId, instanceDigest: envelope.payload.instanceDigest,
			fileSha256, planFileSha256: envelope.payload.plan.fileSha256, policiesSha256: envelope.payload.plan.policiesSha256,
			revisionsSha256: envelope.payload.plan.revisionsSha256, targetCount: envelope.payload.plan.targetCount,
			preparedActorDigest: authorization.preparedActorDigest, approvedActorDigest: authorization.approvedActorDigest,
			appliedActorDigest: authorization.appliedActorDigest, preparedAt: authorization.preparedAt, expiresAt: authorization.expiresAt,
			approvedAt: authorization.approvedAt, appliedAt: authorization.appliedAt, payloadSha256: envelope.signature.payloadSha256,
			receiptSigningKeyId: envelope.signature.keyId, planSignatureBound: envelope.payload.planSignature != null,
			planSignatureSha256: envelope.payload.planSignature?.fileSha256 || "", planSigningKeyId: envelope.payload.planSignature?.keyId || "",
			signatureCryptographicallyVerified: signatureTrusted, signatureTrusted,
			offlineVerificationRequired: !signatureTrusted, bytes,
		});
	}

	async function verifySecurityResetApprovalReceipt(bytes, options = {}) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_APPROVAL_RECEIPT_BYTES) throw new Error("security-reset-approval-receipt-size");
		const text = decoder.decode(bytes);
		let envelope;
		try { envelope = JSON.parse(text); } catch { throw new Error("security-reset-approval-receipt-json"); }
		if (canonicalJSON(envelope) + "\n" !== text || !exactKeys(envelope, ["format", "version", "payload", "signature"]) ||
			envelope.format !== "openfield-account-security-reset-approval-receipt-signed" || envelope.version !== 1 ||
			!exactKeys(envelope.payload, ["format", "version", "instanceDigest", "approvalId", "status", "reset", "authorization"]) ||
			envelope.payload.format !== "openfield-account-security-reset-approval-receipt" || envelope.payload.version !== 1 ||
			!/^[0-9a-f]{64}$/u.test(envelope.payload.instanceDigest || "") || !/^reset-approval-[A-Za-z0-9_-]{16}$/u.test(envelope.payload.approvalId || "") ||
			envelope.payload.status !== "issued" || !exactKeys(envelope.payload.reset, ["targetAccountDigest", "resetDigest", "lifetimeSeconds", "expiresAt"]) ||
			![envelope.payload.reset.targetAccountDigest, envelope.payload.reset.resetDigest].every(value => /^[0-9a-f]{64}$/u.test(value || "")) ||
			!Number.isSafeInteger(envelope.payload.reset.lifetimeSeconds) || envelope.payload.reset.lifetimeSeconds < 3600 ||
			envelope.payload.reset.lifetimeSeconds > 86400 || envelope.payload.reset.lifetimeSeconds % 3600 !== 0 ||
			!canonicalSecondTimestamp(envelope.payload.reset.expiresAt) ||
			!exactKeys(envelope.payload.authorization, ["preparedActorDigest", "preparedAuthenticationMethod", "preparedAt", "approvalExpiresAt", "approvedActorDigest", "approvedAuthenticationMethod", "approvedAt"]) ||
			![envelope.payload.authorization.preparedActorDigest, envelope.payload.authorization.approvedActorDigest].every(value => /^[0-9a-f]{64}$/u.test(value || "")) ||
			![envelope.payload.authorization.preparedAuthenticationMethod, envelope.payload.authorization.approvedAuthenticationMethod].every(value => ["totp", "passkey"].includes(value)) ||
			![envelope.payload.authorization.preparedAt, envelope.payload.authorization.approvalExpiresAt, envelope.payload.authorization.approvedAt].every(canonicalSecondTimestamp) ||
			!exactKeys(envelope.signature, ["algorithm", "keyId", "payload", "payloadSha256", "value"]) || envelope.signature.algorithm !== "Ed25519" ||
			!validApprovalReceiptKeyID(envelope.signature.keyId) || envelope.signature.payload !== "exact compact JSON bytes of account security reset approval receipt" ||
			!/^[0-9a-f]{64}$/u.test(envelope.signature.payloadSha256 || "") || !canonicalBase64URLBytes(envelope.signature.value, 64)) throw new Error("security-reset-approval-receipt-contract");
		const reset = envelope.payload.reset, authorization = envelope.payload.authorization;
		if (authorization.preparedActorDigest === authorization.approvedActorDigest || authorization.preparedActorDigest === reset.targetAccountDigest ||
			authorization.approvedActorDigest === reset.targetAccountDigest) throw new Error("security-reset-approval-receipt-accounts");
		const preparedAt = Date.parse(authorization.preparedAt), approvalExpiresAt = Date.parse(authorization.approvalExpiresAt);
		const approvedAt = Date.parse(authorization.approvedAt), resetExpiresAt = Date.parse(reset.expiresAt);
		if (approvalExpiresAt <= preparedAt || approvedAt < preparedAt || approvedAt > approvalExpiresAt ||
			resetExpiresAt !== approvedAt + reset.lifetimeSeconds * 1000) throw new Error("security-reset-approval-receipt-authorization");
		const payloadBytes = encoder.encode(canonicalJSON(envelope.payload));
		if (hex(await sha256(payloadBytes)) !== envelope.signature.payloadSha256) throw new Error("security-reset-approval-receipt-payload-digest");
		const signatureTrusted = await verifyReceiptWithTrust(envelope, payloadBytes, options.trustKey, "openfield-account-security-reset-approval-receipt-v1");
		const fileDigest = await sha256(bytes);
		const fileSha256 = hex(fileDigest);
		if (options.expectedDigest != null && (!/^[0-9a-f]{64}$/u.test(options.expectedDigest) || options.expectedDigest !== fileSha256)) throw new Error("security-reset-approval-receipt-file-digest");
		const headers = options.headers;
		if (headers && ((headers.get("Content-Type") || "") !== SECURITY_RESET_APPROVAL_RECEIPT_MEDIA_TYPE ||
			(headers.get("Content-Length") || "") !== String(bytes.length) || (headers.get("Content-Digest") || "") !== `sha-256=:${base64Digest(fileDigest)}:` ||
			(headers.get("X-OpenField-Security-Reset-Approval-Id") || "") !== envelope.payload.approvalId ||
			(headers.get("X-OpenField-Security-Reset-Approval-Receipt-Key-Id") || "") !== envelope.signature.keyId)) throw new Error("security-reset-approval-receipt-response-headers");
		return Object.freeze({
			approvalId: envelope.payload.approvalId, instanceDigest: envelope.payload.instanceDigest, status: envelope.payload.status,
			targetAccountDigest: reset.targetAccountDigest, resetDigest: reset.resetDigest, resetLifetimeSeconds: reset.lifetimeSeconds,
			resetExpiresAt: reset.expiresAt, preparedActorDigest: authorization.preparedActorDigest,
			preparedAuthenticationMethod: authorization.preparedAuthenticationMethod, preparedAt: authorization.preparedAt,
			approvalExpiresAt: authorization.approvalExpiresAt, approvedActorDigest: authorization.approvedActorDigest,
			approvedAuthenticationMethod: authorization.approvedAuthenticationMethod, approvedAt: authorization.approvedAt,
			fileSha256, payloadSha256: envelope.signature.payloadSha256, receiptSigningKeyId: envelope.signature.keyId,
			distinctAccounts: true, signatureCryptographicallyVerified: signatureTrusted, signatureTrusted,
			offlineVerificationRequired: !signatureTrusted, bytes,
		});
	}

	async function verifyAccountErasureReceipt(bytes, options = {}) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_APPROVAL_RECEIPT_BYTES) throw new Error("account-erasure-receipt-size");
		const text = decoder.decode(bytes);
		let envelope;
		try { envelope = JSON.parse(text); } catch { throw new Error("account-erasure-receipt-json"); }
		const digest = value => /^sha256-[A-Za-z0-9_-]{43}$/u.test(value || "");
		if (canonicalJSON(envelope) + "\n" !== text || !exactKeys(envelope, ["format", "version", "payload", "signature"]) ||
			envelope.format !== "openfield-account-erasure-receipt-signed" || envelope.version !== 1 ||
			!exactKeys(envelope.payload, ["format", "version", "instanceDigest", "approvalId", "status", "target", "binding", "impact", "authorization", "application"]) ||
			envelope.payload.format !== "openfield-account-erasure-receipt" || envelope.payload.version !== 1 || !digest(envelope.payload.instanceDigest) ||
			!/^erasure-approval-[A-Za-z0-9_-]{16}$/u.test(envelope.payload.approvalId || "") || envelope.payload.status !== "applied" ||
			!exactKeys(envelope.payload.target, ["accountDigest"]) || !digest(envelope.payload.target.accountDigest) ||
			!exactKeys(envelope.payload.binding, ["stateToken", "schemaVersion", "retentionPolicyId", "retentionDisclosureVersion"]) ||
			!digest(envelope.payload.binding.stateToken) || !Number.isSafeInteger(envelope.payload.binding.schemaVersion) || envelope.payload.binding.schemaVersion < 36 ||
			!digest(envelope.payload.binding.retentionPolicyId) || envelope.payload.binding.retentionDisclosureVersion < 3 ||
			!exactKeys(envelope.payload.impact, ["rowsErased", "rowsPseudonymized", "rowsRetained"]) ||
			![envelope.payload.impact.rowsErased, envelope.payload.impact.rowsPseudonymized, envelope.payload.impact.rowsRetained].every(Number.isSafeInteger) ||
			envelope.payload.impact.rowsErased < 0 || envelope.payload.impact.rowsPseudonymized < 1 || envelope.payload.impact.rowsRetained < 0 ||
			!exactKeys(envelope.payload.authorization, ["preparedActorDigest", "preparedAuthenticationMethod", "preparedAt", "approvalExpiresAt", "approvedActorDigest", "approvedAuthenticationMethod", "approvedAt"]) ||
			![envelope.payload.authorization.preparedActorDigest, envelope.payload.authorization.approvedActorDigest].every(digest) ||
			![envelope.payload.authorization.preparedAuthenticationMethod, envelope.payload.authorization.approvedAuthenticationMethod].every(value => ["totp", "passkey"].includes(value)) ||
			![envelope.payload.authorization.preparedAt, envelope.payload.authorization.approvalExpiresAt, envelope.payload.authorization.approvedAt].every(canonicalSecondTimestamp) ||
			!exactKeys(envelope.payload.application, ["tombstoneDigest"]) || !digest(envelope.payload.application.tombstoneDigest) ||
			!exactKeys(envelope.signature, ["algorithm", "keyId", "payload", "payloadSha256", "value"]) || envelope.signature.algorithm !== "Ed25519" ||
			!validApprovalReceiptKeyID(envelope.signature.keyId) || envelope.signature.payload !== "exact compact JSON bytes of account erasure receipt" ||
			!/^[0-9a-f]{64}$/u.test(envelope.signature.payloadSha256 || "") || !canonicalBase64URLBytes(envelope.signature.value, 64)) throw new Error("account-erasure-receipt-contract");
		const authorization = envelope.payload.authorization;
		if (authorization.preparedActorDigest === authorization.approvedActorDigest || authorization.preparedActorDigest === envelope.payload.target.accountDigest ||
			authorization.approvedActorDigest === envelope.payload.target.accountDigest) throw new Error("account-erasure-receipt-accounts");
		const preparedAt = Date.parse(authorization.preparedAt), expiresAt = Date.parse(authorization.approvalExpiresAt), approvedAt = Date.parse(authorization.approvedAt);
		if (expiresAt <= preparedAt || approvedAt < preparedAt || approvedAt > expiresAt) throw new Error("account-erasure-receipt-authorization");
		const payloadBytes = encoder.encode(canonicalJSON(envelope.payload));
		if (hex(await sha256(payloadBytes)) !== envelope.signature.payloadSha256) throw new Error("account-erasure-receipt-payload-digest");
		const signatureTrusted = await verifyReceiptWithTrust(envelope, payloadBytes, options.trustKey, "openfield-account-erasure-receipt-v1");
		const fileDigest = await sha256(bytes), fileSha256 = hex(fileDigest);
		if (options.expectedDigest != null && (!/^[0-9a-f]{64}$/u.test(options.expectedDigest) || options.expectedDigest !== fileSha256)) throw new Error("account-erasure-receipt-file-digest");
		const headers = options.headers;
		if (headers && ((headers.get("Content-Type") || "") !== ACCOUNT_ERASURE_RECEIPT_MEDIA_TYPE ||
			(headers.get("Content-Length") || "") !== String(bytes.length) || (headers.get("Content-Digest") || "") !== `sha-256=:${base64Digest(fileDigest)}:` ||
			(headers.get("X-OpenField-Account-Erasure-Approval-Id") || "") !== envelope.payload.approvalId ||
			(headers.get("X-OpenField-Account-Erasure-Receipt-Key-Id") || "") !== envelope.signature.keyId)) throw new Error("account-erasure-receipt-response-headers");
		return Object.freeze({
			approvalId: envelope.payload.approvalId, status: envelope.payload.status, instanceDigest: envelope.payload.instanceDigest,
			targetAccountDigest: envelope.payload.target.accountDigest, stateToken: envelope.payload.binding.stateToken,
			schemaVersion: envelope.payload.binding.schemaVersion, retentionPolicyId: envelope.payload.binding.retentionPolicyId,
			retentionDisclosureVersion: envelope.payload.binding.retentionDisclosureVersion, rowsErased: envelope.payload.impact.rowsErased,
			rowsPseudonymized: envelope.payload.impact.rowsPseudonymized, rowsRetained: envelope.payload.impact.rowsRetained,
			preparedActorDigest: authorization.preparedActorDigest, preparedAuthenticationMethod: authorization.preparedAuthenticationMethod,
			preparedAt: authorization.preparedAt, approvalExpiresAt: authorization.approvalExpiresAt,
			approvedActorDigest: authorization.approvedActorDigest, approvedAuthenticationMethod: authorization.approvedAuthenticationMethod,
			approvedAt: authorization.approvedAt, tombstoneDigest: envelope.payload.application.tombstoneDigest, distinctAccounts: true,
			fileSha256, payloadSha256: envelope.signature.payloadSha256, receiptSigningKeyId: envelope.signature.keyId,
			signatureCryptographicallyVerified: signatureTrusted, signatureTrusted, offlineVerificationRequired: !signatureTrusted, bytes,
		});
	}

	async function verifyRolloutReceipt(bytes, options = {}) {
		if (!(bytes instanceof Uint8Array) || bytes.length < 1 || bytes.length > MAX_APPROVAL_RECEIPT_BYTES) throw new Error("rollout-receipt-size");
		const text = decoder.decode(bytes);
		let envelope;
		try { envelope = JSON.parse(text); } catch { throw new Error("rollout-receipt-json"); }
		const payloadKeys = ["format", "version", "instanceDigest", "rolloutId", "approvalId", "status"];
		if (envelope?.payload?.failureCode != null) payloadKeys.push("failureCode");
		payloadKeys.push("plan", "authorization", "schedule");
		if (envelope?.payload?.planSignature != null) payloadKeys.push("planSignature");
		if (canonicalJSON(envelope) + "\n" !== text || !exactKeys(envelope, ["format", "version", "payload", "signature"]) ||
			envelope.format !== "openfield-team-host-policy-rollout-transition-receipt-signed" || envelope.version !== 1 ||
			!exactKeys(envelope.payload, payloadKeys) || envelope.payload.format !== "openfield-team-host-policy-rollout-transition-receipt" || envelope.payload.version !== 1 ||
			!/^[0-9a-f]{64}$/u.test(envelope.payload.instanceDigest || "") || !/^policy-rollout-[A-Za-z0-9_-]{16}$/u.test(envelope.payload.rolloutId || "") ||
			!/^policy-approval-[A-Za-z0-9_-]{16}$/u.test(envelope.payload.approvalId || "") ||
			!["applied", "failed", "expired", "cancelled"].includes(envelope.payload.status) ||
			(envelope.payload.status === "failed" ? !["stale_revision", "invalid_binding"].includes(envelope.payload.failureCode) : envelope.payload.failureCode != null) ||
			!exactKeys(envelope.payload.plan, ["fileSha256", "policiesSha256", "revisionsSha256", "targetCount"]) ||
			![envelope.payload.plan.fileSha256, envelope.payload.plan.policiesSha256, envelope.payload.plan.revisionsSha256].every(value => /^[0-9a-f]{64}$/u.test(value || "")) ||
			!Number.isSafeInteger(envelope.payload.plan.targetCount) || envelope.payload.plan.targetCount < 1 || envelope.payload.plan.targetCount > MAX_POLICIES ||
			!exactKeys(envelope.payload.authorization, ["preparedActorDigest", "preparedAt", "expiresAt", "approvedActorDigest", "approvedAt"]) ||
			![envelope.payload.authorization.preparedActorDigest, envelope.payload.authorization.approvedActorDigest].every(value => /^[0-9a-f]{64}$/u.test(value || "")) ||
			envelope.payload.authorization.preparedActorDigest === envelope.payload.authorization.approvedActorDigest ||
			![envelope.payload.authorization.preparedAt, envelope.payload.authorization.expiresAt, envelope.payload.authorization.approvedAt].every(canonicalSecondTimestamp) ||
			!exactKeys(envelope.payload.schedule, envelope.payload.schedule?.terminalActorDigest == null
				? ["scheduledActorDigest", "terminalActorKind", "createdAt", "scheduledFor", "completedAt"]
				: ["scheduledActorDigest", "terminalActorKind", "terminalActorDigest", "createdAt", "scheduledFor", "completedAt"]) ||
			!/^[0-9a-f]{64}$/u.test(envelope.payload.schedule.scheduledActorDigest || "") ||
			![envelope.payload.schedule.createdAt, envelope.payload.schedule.scheduledFor, envelope.payload.schedule.completedAt].every(canonicalSecondTimestamp) ||
			!exactKeys(envelope.signature, ["algorithm", "keyId", "payload", "payloadSha256", "value"]) || envelope.signature.algorithm !== "Ed25519" ||
			!validApprovalReceiptKeyID(envelope.signature.keyId) || envelope.signature.payload !== "exact compact JSON bytes of team Host policy rollout transition receipt" ||
			!/^[0-9a-f]{64}$/u.test(envelope.signature.payloadSha256 || "") || !canonicalBase64URLBytes(envelope.signature.value, 64)) throw new Error("rollout-receipt-contract");
		const authorization = envelope.payload.authorization, schedule = envelope.payload.schedule;
		if (envelope.payload.status === "applied" && (schedule.terminalActorKind !== "scheduled_account" || schedule.terminalActorDigest !== schedule.scheduledActorDigest) ||
			envelope.payload.status === "cancelled" && (schedule.terminalActorKind !== "cancelling_account" || !/^[0-9a-f]{64}$/u.test(schedule.terminalActorDigest || "")) ||
			["failed", "expired"].includes(envelope.payload.status) && (schedule.terminalActorKind !== "local_scheduler" || schedule.terminalActorDigest != null)) throw new Error("rollout-receipt-terminal-authority");
		const preparedAt = Date.parse(authorization.preparedAt), expiresAt = Date.parse(authorization.expiresAt), approvedAt = Date.parse(authorization.approvedAt);
		const createdAt = Date.parse(schedule.createdAt), scheduledFor = Date.parse(schedule.scheduledFor), completedAt = Date.parse(schedule.completedAt);
		if (expiresAt <= preparedAt || approvedAt < preparedAt || approvedAt >= expiresAt || createdAt < approvedAt ||
			scheduledFor <= createdAt || scheduledFor >= expiresAt || completedAt < createdAt ||
			(["applied", "failed"].includes(envelope.payload.status) && (completedAt < scheduledFor || completedAt >= expiresAt)) ||
			envelope.payload.status === "expired" && completedAt < scheduledFor) throw new Error("rollout-receipt-transition");
		if (envelope.payload.planSignature != null && (!exactKeys(envelope.payload.planSignature, ["fileSha256", "keyId", "expiresAt"]) ||
			!/^[0-9a-f]{64}$/u.test(envelope.payload.planSignature.fileSha256 || "") || !validApprovalReceiptKeyID(envelope.payload.planSignature.keyId) ||
			!canonicalSecondTimestamp(envelope.payload.planSignature.expiresAt) || Date.parse(envelope.payload.planSignature.expiresAt) < expiresAt)) throw new Error("rollout-receipt-plan-signature");
		const payloadBytes = encoder.encode(canonicalJSON(envelope.payload));
		if (hex(await sha256(payloadBytes)) !== envelope.signature.payloadSha256) throw new Error("rollout-receipt-payload-digest");
		const signatureTrusted = await verifyReceiptWithTrust(envelope, payloadBytes, options.trustKey, "openfield-team-host-policy-rollout-transition-receipt-v1");
		const fileDigest = await sha256(bytes), fileSha256 = hex(fileDigest);
		if (options.expectedDigest != null && (!/^[0-9a-f]{64}$/u.test(options.expectedDigest) || options.expectedDigest !== fileSha256)) throw new Error("rollout-receipt-file-digest");
		const headers = options.headers;
		if (headers && ((headers.get("Content-Type") || "") !== ROLLOUT_RECEIPT_MEDIA_TYPE ||
			(headers.get("Content-Length") || "") !== String(bytes.length) || (headers.get("Content-Digest") || "") !== `sha-256=:${base64Digest(fileDigest)}:` ||
			(headers.get("X-OpenField-Rollout-Id") || "") !== envelope.payload.rolloutId ||
			(headers.get("X-OpenField-Rollout-Receipt-Key-Id") || "") !== envelope.signature.keyId ||
			(headers.get("X-OpenField-Evidence-Scope") || "") !== "server-transition-only")) throw new Error("rollout-receipt-response-headers");
		return Object.freeze({
			rolloutId: envelope.payload.rolloutId, approvalId: envelope.payload.approvalId, status: envelope.payload.status,
			failureCode: envelope.payload.failureCode || "", instanceDigest: envelope.payload.instanceDigest,
			fileSha256, planFileSha256: envelope.payload.plan.fileSha256, policiesSha256: envelope.payload.plan.policiesSha256,
			revisionsSha256: envelope.payload.plan.revisionsSha256, targetCount: envelope.payload.plan.targetCount,
			preparedActorDigest: authorization.preparedActorDigest, approvedActorDigest: authorization.approvedActorDigest,
			scheduledActorDigest: schedule.scheduledActorDigest, preparedAt: authorization.preparedAt, expiresAt: authorization.expiresAt,
			terminalActorKind: schedule.terminalActorKind, terminalActorDigest: schedule.terminalActorDigest || "",
			approvedAt: authorization.approvedAt, createdAt: schedule.createdAt, scheduledFor: schedule.scheduledFor, completedAt: schedule.completedAt,
			payloadSha256: envelope.signature.payloadSha256, receiptSigningKeyId: envelope.signature.keyId,
			planSignatureBound: envelope.payload.planSignature != null, planSignatureSha256: envelope.payload.planSignature?.fileSha256 || "",
			planSigningKeyId: envelope.payload.planSignature?.keyId || "", signatureCryptographicallyVerified: signatureTrusted,
			signatureTrusted, offlineVerificationRequired: !signatureTrusted, serverTransitionOnly: true, agentExecutionProven: false, bytes,
		});
	}

	function validApprovalReceiptKeyID(value) {
		return typeof value === "string" && value.startsWith("ed25519-") && canonicalBase64URLBytes(value.slice(8), 32);
	}

	const api = Object.freeze({
		verify, verifySignature, verifyApprovalReceipt, verifyRolloutReceipt, verifySecurityResetApprovalReceipt, verifyAccountErasureReceipt, verifyAuditSignedPayload, parseAuditTrustKey, parseAuditTrustBundle, parseAuditTrustMaterial, auditTrustKeySetID, auditTrustKeySetDiff, revisionDigest, encodeBase64URL, maxBytes: MAX_BYTES, maxSignatureBytes: MAX_SIGNATURE_BYTES,
		maxApprovalReceiptBytes: MAX_APPROVAL_RECEIPT_BYTES, maxPolicies: MAX_POLICIES, mediaType: MEDIA_TYPE,
		maxAuditTrustKeyBytes: MAX_AUDIT_TRUST_KEY_BYTES, maxAuditTrustBundleBytes: MAX_AUDIT_TRUST_BUNDLE_BYTES, maxAuditTrustKeys: MAX_AUDIT_TRUST_KEYS,
		approvalReceiptMediaType: APPROVAL_RECEIPT_MEDIA_TYPE, rolloutReceiptMediaType: ROLLOUT_RECEIPT_MEDIA_TYPE, securityResetApprovalReceiptMediaType: SECURITY_RESET_APPROVAL_RECEIPT_MEDIA_TYPE, accountErasureReceiptMediaType: ACCOUNT_ERASURE_RECEIPT_MEDIA_TYPE,
	});
	root.OpenFieldTeamPolicyPlan = api;
	if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
