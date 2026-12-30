(function (root, factory) {
	"use strict";
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldRTCFrameWindow = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
	"use strict";

	const frameHeaderBytes = 16;
	const chunkPayloadBytes = 16 * 1024;
	const maxFrameBytes = 16 * 1024 * 1024;
	const maxChunks = maxFrameBytes / chunkPayloadBytes;
	const maxIncompleteFrames = 8;
	const maxReservedBytes = 32 * 1024 * 1024;
	const frameTimeoutMilliseconds = 1500;
	const maxPendingPayloads = 8;
	const maxPendingPayloadBytes = 32 * 1024 * 1024;
	const uint32Range = 0x100000000;
	const uint32HalfRange = 0x80000000;

	function validUint32(value) {
		return Number.isInteger(value) && value >= 0 && value < uint32Range;
	}

	function isNewerFrameID(candidate, reference) {
		if (!validUint32(candidate) || !validUint32(reference) || candidate === reference) return false;
		const distance = (candidate - reference) >>> 0;
		return distance > 0 && distance < uint32HalfRange;
	}

	function exactChunkLength(index, count, total) {
		if (!Number.isInteger(index) || !Number.isInteger(count) || !Number.isInteger(total) ||
			count < 1 || count > maxChunks || index < 0 || index >= count || total < 1 || total > maxFrameBytes ||
			count !== Math.ceil(total / chunkPayloadBytes)) return 0;
		return index + 1 < count ? chunkPayloadBytes : total - chunkPayloadBytes * (count - 1);
	}

	function create(options) {
		const settings = options && typeof options === "object" ? options : {};
		const schedule = typeof settings.setTimeout === "function" ? settings.setTimeout :
			(typeof setTimeout === "function" ? setTimeout : null);
		const cancel = typeof settings.clearTimeout === "function" ? settings.clearTimeout :
			(typeof clearTimeout === "function" ? clearTimeout : null);
		const onDrop = typeof settings.onDrop === "function" ? settings.onDrop : function () {};
		if (!schedule || !cancel) return null;

		const frames = new Map();
		let reservedBytes = 0;
		let latestApplied = null;

		function notify(frameID, reason) {
			try { onDrop(Object.freeze({ frameID, reason })); } catch {}
		}

		function remove(frameID, reason, report) {
			const frame = frames.get(frameID);
			if (!frame) return false;
			frames.delete(frameID);
			cancel(frame.timer);
			reservedBytes -= frame.total;
			if (report) notify(frameID, reason);
			return true;
		}

		function evictFor(total) {
			while (frames.size >= maxIncompleteFrames || reservedBytes + total > maxReservedBytes) {
				const oldest = frames.keys().next();
				if (oldest.done || !remove(oldest.value, "pressure", true)) return false;
			}
			return true;
		}

		function push(chunk) {
			if (!chunk || typeof chunk !== "object" || !validUint32(chunk.frameID) ||
				!(chunk.payload instanceof Uint8Array)) return Object.freeze({ status: "invalid" });
			const expectedLength = exactChunkLength(chunk.index, chunk.count, chunk.total);
			if (!expectedLength || chunk.payload.byteLength !== expectedLength) return Object.freeze({ status: "invalid" });
			if (latestApplied !== null && !isNewerFrameID(chunk.frameID, latestApplied)) {
				return Object.freeze({ status: "stale", frameID: chunk.frameID });
			}

			let frame = frames.get(chunk.frameID);
			if (!frame) {
				if (!evictFor(chunk.total)) return Object.freeze({ status: "invalid" });
				frame = {
					count: chunk.count, total: chunk.total, parts: new Array(chunk.count),
					received: 0, size: 0, timer: 0,
				};
				frame.timer = schedule(function () { remove(chunk.frameID, "timeout", true); }, frameTimeoutMilliseconds);
				frames.set(chunk.frameID, frame);
				reservedBytes += chunk.total;
			}
			if (frame.count !== chunk.count || frame.total !== chunk.total) {
				remove(chunk.frameID, "inconsistent", true);
				return Object.freeze({ status: "invalid", frameID: chunk.frameID });
			}
			if (frame.parts[chunk.index]) return Object.freeze({ status: "duplicate", frameID: chunk.frameID });
			frame.parts[chunk.index] = chunk.payload;
			frame.received += 1;
			frame.size += chunk.payload.byteLength;
			if (frame.size > frame.total) {
				remove(chunk.frameID, "size", true);
				return Object.freeze({ status: "invalid", frameID: chunk.frameID });
			}
			if (frame.received !== frame.count) return Object.freeze({ status: "pending", frameID: chunk.frameID });
			if (frame.size !== frame.total) {
				remove(chunk.frameID, "size", true);
				return Object.freeze({ status: "invalid", frameID: chunk.frameID });
			}

			const ciphertext = new Uint8Array(frame.total);
			let offset = 0;
			for (const part of frame.parts) {
				ciphertext.set(part, offset);
				offset += part.byteLength;
			}
			remove(chunk.frameID, "complete", false);
			return Object.freeze({ status: "complete", frameID: chunk.frameID, ciphertext });
		}

		function markApplied(frameID) {
			if (!validUint32(frameID) || (latestApplied !== null && !isNewerFrameID(frameID, latestApplied))) return false;
			latestApplied = frameID;
			for (const candidate of [...frames.keys()]) {
				if (!isNewerFrameID(candidate, frameID)) remove(candidate, "superseded", false);
			}
			return true;
		}

		function clear() {
			for (const frame of frames.values()) cancel(frame.timer);
			frames.clear();
			reservedBytes = 0;
			latestApplied = null;
		}

		function snapshot() {
			return Object.freeze({ incompleteFrames: frames.size, reservedBytes, latestApplied });
		}

		return Object.freeze({ push, markApplied, clear, snapshot });
	}

	function createPayloadQueue(options) {
		const settings = options && typeof options === "object" ? options : {};
		const consume = typeof settings.consume === "function" ? settings.consume : null;
		const onPressure = typeof settings.onPressure === "function" ? settings.onPressure : function () {};
		const onError = typeof settings.onError === "function" ? settings.onError : function () {};
		if (!consume) return null;

		let pending = [];
		let pendingBytes = 0;
		let active = false;

		function notify(callback, value) {
			try { callback(Object.freeze(value)); } catch {}
		}

		async function drain() {
			if (active) return;
			active = true;
			try {
				while (pending.length > 0) {
					const item = pending.shift();
					pendingBytes -= item.size;
					try { await consume(item.value, item.metadata); }
					catch { notify(onError, { reason: "consumer" }); }
				}
			} finally {
				active = false;
				if (pending.length > 0) void drain();
			}
		}

		function push(value, size, metadata) {
			if (!Number.isSafeInteger(size) || size < 1 || size > maxFrameBytes) return Object.freeze({ status: "invalid" });
			let dropped = 0;
			if (pending.length >= maxPendingPayloads || pendingBytes + size > maxPendingPayloadBytes) {
				dropped = pending.length;
				pending = [];
				pendingBytes = 0;
				if (dropped > 0) notify(onPressure, { dropped });
			}
			pending.push({ value, size, metadata });
			pendingBytes += size;
			void drain();
			return Object.freeze({ status: "queued", dropped });
		}

		function clear() {
			const dropped = pending.length;
			pending = [];
			pendingBytes = 0;
			return dropped;
		}

		function snapshot() {
			return Object.freeze({ pendingPayloads: pending.length, pendingBytes, active });
		}

		return Object.freeze({ push, clear, snapshot });
	}

	return Object.freeze({
		create, createPayloadQueue, exactChunkLength, isNewerFrameID,
		frameHeaderBytes, chunkPayloadBytes, maxFrameBytes, maxChunks,
		maxIncompleteFrames, maxReservedBytes, frameTimeoutMilliseconds,
		maxPendingPayloads, maxPendingPayloadBytes,
	});
});
