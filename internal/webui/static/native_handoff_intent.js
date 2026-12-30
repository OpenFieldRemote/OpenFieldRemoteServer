(() => {
	"use strict";

	const operations = Object.freeze(new Set([
		"account-status", "devices", "port-forward", "terminal", "wake-targets", "wake",
		"power-shutdown", "power-restart", "files-list", "file-get", "file-put",
		"directories-list", "directory-get", "directory-put",
	]));
	const fileOperations = Object.freeze(new Set(["file-get", "file-put", "directory-get", "directory-put"]));
	const intentKeys = "deviceId,name,port,targetId,version";
	const devicePattern = /^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/u;
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	const encoder = new TextEncoder();

	function canonicalBase64URL(value, expectedBytes) {
		if (typeof value !== "string" || value.length === 0) return false;
		let accumulator = 0;
		let bits = 0;
		const bytes = [];
		for (const character of value) {
			const index = alphabet.indexOf(character);
			if (index < 0) return false;
			accumulator = (accumulator << 6) | index;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				bytes.push((accumulator >>> bits) & 0xff);
				accumulator &= bits === 0 ? 0 : (1 << bits) - 1;
			}
		}
		if (bits !== 0 && accumulator !== 0 || bytes.length !== expectedBytes) return false;
		let encoded = "";
		accumulator = 0;
		bits = 0;
		for (const byte of bytes) {
			accumulator = (accumulator << 8) | byte;
			bits += 8;
			while (bits >= 6) {
				bits -= 6;
				encoded += alphabet[(accumulator >>> bits) & 0x3f];
				accumulator &= bits === 0 ? 0 : (1 << bits) - 1;
			}
		}
		if (bits !== 0) encoded += alphabet[(accumulator << (6 - bits)) & 0x3f];
		return encoded === value;
	}

	function validUnicode(value) {
		for (let index = 0; index < value.length; index += 1) {
			const unit = value.charCodeAt(index);
			if (unit >= 0xd800 && unit <= 0xdbff) {
				if (index + 1 >= value.length) return false;
				const next = value.charCodeAt(index + 1);
				if (next < 0xdc00 || next > 0xdfff) return false;
				index += 1;
			} else if (unit >= 0xdc00 && unit <= 0xdfff) {
				return false;
			}
		}
		return true;
	}

	function validRemoteName(value) {
		return typeof value === "string" && value !== "" && value !== "." && value !== ".." &&
			validUnicode(value) && encoder.encode(value).length <= 255 && !/[\/\\]/u.test(value) &&
			!value.startsWith(".openfield-upload-") && !/[\u0000-\u001f\u007f]/u.test(value);
	}

	function valid(operation, intent) {
		if (!operations.has(operation) || !intent || typeof intent !== "object" || Array.isArray(intent) ||
			Object.keys(intent).sort().join(",") !== intentKeys || intent.version !== 1 ||
			typeof intent.deviceId !== "string" || typeof intent.name !== "string" ||
			typeof intent.targetId !== "string" || !Number.isSafeInteger(intent.port)) return false;
		const noDevice = operation === "account-status" || operation === "devices";
		if (noDevice ? intent.deviceId !== "" : !devicePattern.test(intent.deviceId)) return false;
		if (operation === "port-forward") return intent.port >= 1 && intent.port <= 65535 && intent.name === "" && intent.targetId === "";
		if (fileOperations.has(operation)) return intent.port === 0 && intent.targetId === "" && validRemoteName(intent.name);
		if (operation === "wake") return intent.port === 0 && intent.name === "" && canonicalBase64URL(intent.targetId, 16);
		return intent.port === 0 && intent.name === "" && intent.targetId === "";
	}

	function canonicalPayload(operation, intent) {
		if (!valid(operation, intent)) return null;
		const canonicalIntent = {
			version: intent.version,
			deviceId: intent.deviceId,
			port: intent.port,
			name: intent.name,
			targetId: intent.targetId,
		};
		return encoder.encode(`openfield-native-intent-v1\n${operation}\n${JSON.stringify(canonicalIntent)}`);
	}

	function encodeDigest(bytes) {
		let encoded = "";
		let accumulator = 0;
		let bits = 0;
		for (const byte of bytes) {
			accumulator = (accumulator << 8) | byte;
			bits += 8;
			while (bits >= 6) {
				bits -= 6;
				encoded += alphabet[(accumulator >>> bits) & 0x3f];
				accumulator &= bits === 0 ? 0 : (1 << bits) - 1;
			}
		}
		if (bits !== 0) encoded += alphabet[(accumulator << (6 - bits)) & 0x3f];
		return encoded;
	}

	async function digest(operation, intent, subtle = globalThis.crypto?.subtle) {
		const payload = canonicalPayload(operation, intent);
		if (!payload || !subtle || typeof subtle.digest !== "function") return null;
		try {
			return encodeDigest(new Uint8Array(await subtle.digest("SHA-256", payload)));
		} catch {
			return null;
		}
	}

	async function verify(operation, intent, expected, subtle = globalThis.crypto?.subtle) {
		if (!canonicalBase64URL(expected, 32)) return false;
		const actual = await digest(operation, intent, subtle);
		if (actual === null || actual.length !== expected.length) return false;
		let difference = 0;
		for (let index = 0; index < actual.length; index += 1) difference |= actual.charCodeAt(index) ^ expected.charCodeAt(index);
		return difference === 0;
	}

	Object.defineProperty(globalThis, "OpenFieldNativeHandoffIntent", {
		value: Object.freeze({ valid, digest, verify }),
		writable: false,
		configurable: false,
	});
})();
