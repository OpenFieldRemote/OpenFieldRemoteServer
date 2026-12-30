(() => {
	"use strict";

	const devicePattern = /^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/u;
	const expectedKeys = Object.freeze(["deviceId", "localPort", "remotePort"]);
	const expectedPlanKeys = Object.freeze(["deviceId", "localPort", "remotePort", "serverOrigin"]);
	const planFormat = "openfield-native-port-plan";
	const planVersion = 1;
	const planMediaType = "application/vnd.openfield.native-port-plan+json";

	function exactInput(input) {
		return Boolean(input && typeof input === "object" && !Array.isArray(input) &&
			Object.keys(input).sort().join(",") === expectedKeys.join(","));
	}

	function validPort(value) {
		return Number.isSafeInteger(value) && value >= 1 && value <= 65535;
	}

	function validOrigin(value) {
		if (typeof value !== "string" || value.length === 0 || value.trim() !== value) return false;
		try {
			const parsed = new URL(value);
			const host = parsed.hostname.toLowerCase();
			const loopback = host === "localhost" || host === "[::1]" || /^127(?:\.[0-9]{1,3}){3}$/u.test(host);
			return parsed.origin === value && parsed.username === "" && parsed.password === "" && parsed.pathname === "/" &&
				parsed.search === "" && parsed.hash === "" && (parsed.protocol === "https:" || parsed.protocol === "http:" && loopback);
		} catch {
			return false;
		}
	}

	function plan(input) {
		if (!exactInput(input) || !devicePattern.test(input.deviceId) || !validPort(input.localPort) || !validPort(input.remotePort)) return null;
		const listener = `127.0.0.1:${input.localPort}`;
		const target = `127.0.0.1:${input.remotePort}`;
		const argumentsList = Object.freeze(["-device", input.deviceId, "-listen", listener, "-remote-port", String(input.remotePort)]);
		return Object.freeze({
			deviceId: input.deviceId,
			localPort: input.localPort,
			remotePort: input.remotePort,
			listener,
			target,
			arguments: argumentsList,
			fragment: argumentsList.join(" "),
		});
	}

	function portPlan(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== expectedPlanKeys.join(",") ||
			!validOrigin(input.serverOrigin) || !devicePattern.test(input.deviceId) || !validPort(input.localPort) || !validPort(input.remotePort)) return null;
		const payload = Object.freeze({
			format: planFormat,
			version: planVersion,
			serverOrigin: input.serverOrigin,
			deviceId: input.deviceId,
			localPort: input.localPort,
			remotePort: input.remotePort,
		});
		return Object.freeze({
			payload,
			json: `${JSON.stringify(payload)}\n`,
			mediaType: planMediaType,
			fileName: "openfield-port-plan.json",
		});
	}

	Object.defineProperty(globalThis, "OpenFieldNativePortHandoff", {
		value: Object.freeze({ plan, portPlan }),
		writable: false,
		configurable: false,
	});
})();
