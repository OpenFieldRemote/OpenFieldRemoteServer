(() => {
	"use strict";
	const encoder = new TextEncoder();
	const exactKeys = "description,negotiationId,sessionId,sha256,type";
	const negotiationPattern = /^[A-Za-z0-9_-]{16,64}$/u;
	const digestPattern = /^[0-9a-f]{64}$/u;

	function validIdentity(sessionId, negotiationId) {
		return typeof sessionId === "string" && sessionId.length > 0 && sessionId.length <= 256 &&
			typeof negotiationId === "string" && negotiationPattern.test(negotiationId);
	}

	async function digest(sdp) {
		if (typeof sdp !== "string" || sdp.length === 0 || encoder.encode(sdp).byteLength > 1024 * 1024) throw new Error("invalid SDP");
		const value = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(sdp)));
		return Array.from(value, byte => byte.toString(16).padStart(2, "0")).join("");
	}

	async function commitment(sessionId, negotiationId, description, sdp) {
		if (!validIdentity(sessionId, negotiationId) || !["offer", "answer"].includes(description)) throw new Error("invalid SDP commitment identity");
		return { type: "webrtc_sdp_commitment", sessionId, negotiationId, description, sha256: await digest(sdp) };
	}

	function accept(payload, sessionId, negotiationId, description = "answer") {
		if (!validIdentity(sessionId, negotiationId) || payload?.type !== "webrtc_sdp_commitment" ||
			payload.sessionId !== sessionId || payload.negotiationId !== negotiationId || payload.description !== description ||
			Object.keys(payload).sort().join(",") !== exactKeys || !digestPattern.test(payload.sha256)) throw new Error("invalid SDP commitment");
		return Object.freeze({ ...payload });
	}

	async function matches(message, sdp) {
		return Boolean(message && digestPattern.test(message.sha256) && message.sha256 === await digest(sdp));
	}

	function verification(message) {
		if (!message || message.type !== "webrtc_sdp_commitment" || message.description !== "answer" ||
			!validIdentity(message.sessionId, message.negotiationId) || !digestPattern.test(message.sha256)) throw new Error("invalid SDP verification");
		return {
			type: "webrtc_sdp_verified", sessionId: message.sessionId, negotiationId: message.negotiationId,
			description: "answer", sha256: message.sha256,
		};
	}

	window.OpenFieldRTCSDPAuth = Object.freeze({ digest, commitment, accept, matches, verification });
})();
