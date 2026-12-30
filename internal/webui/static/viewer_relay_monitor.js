(() => {
	"use strict";

	const schemaVersion = 1;
	const storageKey = "openfield-viewer-relay-monitor-budget-v1";
	const dayMilliseconds = 24 * 60 * 60 * 1000;
	const retryMilliseconds = 60 * 1000;
	const policies = Object.freeze({
		off: Object.freeze({intervalMilliseconds: 0, maximum24h: 0}),
		low: Object.freeze({intervalMilliseconds: 4 * 60 * 60 * 1000, maximum24h: 6}),
		standard: Object.freeze({intervalMilliseconds: 60 * 60 * 1000, maximum24h: 24}),
	});

	function exactKeys(value, keys) {
		if (!value || typeof value !== "object" || Array.isArray(value)) return false;
		const actual = Object.keys(value).sort(), expected = keys.slice().sort();
		return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
	}

	function canonicalToken(value) {
		if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(value)) return false;
		try {
			const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=");
			return binary.length === 32 && btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "") === value;
		} catch {
			return false;
		}
	}

	function validConsentResponse(value, nowSeconds = Math.floor(Date.now() / 1000)) {
		return exactKeys(value, ["schemaVersion", "consentToken", "expiresAt"]) && value.schemaVersion === schemaVersion &&
			canonicalToken(value.consentToken) && Number.isSafeInteger(value.expiresAt) && value.expiresAt > nowSeconds + 60 &&
			value.expiresAt <= nowSeconds + 8 * 60 * 60 + 60;
	}

	function validProbeReceipt(value) {
		if (!exactKeys(value, ["schemaVersion", "probe"]) || value.schemaVersion !== schemaVersion ||
			!exactKeys(value.probe, ["schemaVersion", "vantage", "purpose", "outcome", "stage"]) || value.probe.schemaVersion !== schemaVersion ||
			value.probe.vantage !== "viewer" || value.probe.purpose !== "periodic") return false;
		if (value.probe.outcome === "passed") return value.probe.stage === "complete";
		if (value.probe.outcome === "failed") return ["credentials", "allocation", "echo"].includes(value.probe.stage);
		return value.probe.outcome === "suppressed" && ["unsupported", "busy", "local_policy", "visibility"].includes(value.probe.stage);
	}

	function decodeBudget(storage, nowMilliseconds) {
		let raw;
		try {
			raw = storage.getItem(storageKey);
		} catch {
			throw new Error("viewer_monitor_storage");
		}
		if (raw === null) return [];
		let value;
		try {
			value = JSON.parse(raw);
		} catch {
			throw new Error("viewer_monitor_storage");
		}
		if (!exactKeys(value, ["version", "timestamps"]) || value.version !== 1 || !Array.isArray(value.timestamps) || value.timestamps.length > 24) {
			throw new Error("viewer_monitor_storage");
		}
		let previous = 0;
		for (const timestamp of value.timestamps) {
			if (!Number.isSafeInteger(timestamp) || timestamp <= previous || timestamp * 1000 > nowMilliseconds) throw new Error("viewer_monitor_storage");
			previous = timestamp;
		}
		const cutoff = Math.floor((nowMilliseconds - dayMilliseconds) / 1000);
		return value.timestamps.filter(timestamp => timestamp > cutoff);
	}

	function writeBudget(storage, timestamps) {
		const wire = JSON.stringify({version: 1, timestamps});
		try {
			storage.setItem(storageKey, wire);
			if (storage.getItem(storageKey) !== wire) throw new Error("viewer_monitor_storage");
		} catch {
			throw new Error("viewer_monitor_storage");
		}
	}

	function reserveBudget(storage, policy, nowMilliseconds) {
		const rule = policies[policy];
		if (!rule || policy === "off") throw new Error("viewer_monitor_policy");
		const timestamps = decodeBudget(storage, nowMilliseconds);
		if (timestamps.length >= rule.maximum24h) return Object.freeze({accepted: false, nextAt: (timestamps[0] + 24 * 60 * 60) * 1000});
		const last = timestamps.at(-1) || 0;
		if (last && nowMilliseconds < last * 1000 + rule.intervalMilliseconds) {
			return Object.freeze({accepted: false, nextAt: last * 1000 + rule.intervalMilliseconds});
		}
		const timestamp = Math.floor(nowMilliseconds / 1000);
		if (timestamp <= last) return Object.freeze({accepted: false, nextAt: (last + 1) * 1000});
		timestamps.push(timestamp);
		writeBudget(storage, timestamps);
		return Object.freeze({accepted: true, nextAt: nowMilliseconds + rule.intervalMilliseconds, used24h: timestamps.length});
	}

	function createController(options) {
		if (!options || typeof options.run !== "function") throw new TypeError("Viewer monitor run callback is required");
		const storage = options.storage || globalThis.localStorage;
		const now = typeof options.now === "function" ? options.now : Date.now;
		const scheduleTimeout = typeof options.setTimeout === "function" ? options.setTimeout : globalThis.setTimeout.bind(globalThis);
		const cancelTimeout = typeof options.clearTimeout === "function" ? options.clearTimeout : globalThis.clearTimeout.bind(globalThis);
		const visible = typeof options.visible === "function" ? options.visible : () => document.visibilityState === "visible";
		const focused = typeof options.focused === "function" ? options.focused : () => document.hasFocus();
		const active = typeof options.active === "function" ? options.active : () => true;
		const onChange = typeof options.onChange === "function" ? options.onChange : () => {};
		let policy = "off", consent = null, nextAt = 0, intervalMilliseconds = 0, timer = 0, running = false, abortController = null, abortReason = "", disposed = false, lastResult = null, reason = "off";

		function snapshot() {
			let used24h = 0;
			try { used24h = decodeBudget(storage, now()).length; } catch { reason = "storage"; }
			return Object.freeze({policy, running, nextAt, reason, used24h, lastResult});
		}

		function publish() { onChange(snapshot()); }

		function clearTimer() {
			if (timer) cancelTimeout(timer);
			timer = 0;
		}

		function schedule(delay) {
			clearTimer();
			if (disposed || policy === "off") return;
			timer = scheduleTimeout(() => { timer = 0; void refresh(); }, Math.max(1, delay));
		}

		function abort(stage) {
			if (!abortController || abortController.signal.aborted) return;
			abortReason = stage;
			abortController.abort();
		}

		async function runDue() {
			if (running || policy === "off" || disposed) return;
			const current = now();
			if (!consent || !validConsentResponse(consent, Math.floor(current / 1000)) || consent.expiresAt * 1000 <= current + 60 * 1000) {
				stop("expired");
				return;
			}
			if (!active() || !visible() || !focused()) {
				reason = "paused";
				schedule(retryMilliseconds);
				publish();
				return;
			}
			let reservation;
			try {
				reservation = reserveBudget(storage, policy, current);
			} catch {
				stop("storage");
				return;
			}
			if (!reservation.accepted) {
				reason = "local_budget";
				nextAt = reservation.nextAt;
				schedule(Math.max(1, nextAt - current));
				publish();
				return;
			}
			running = true;
			reason = "running";
			nextAt = Math.max(reservation.nextAt, current + intervalMilliseconds);
			abortController = new AbortController();
			abortReason = "";
			publish();
			try {
				lastResult = await options.run(consent, Object.freeze({signal: abortController.signal, abortReason: () => abortReason || "interrupted"}));
				reason = "waiting";
			} catch {
				reason = "failed";
			} finally {
				running = false;
				abortController = null;
				if (!disposed && policy !== "off") schedule(Math.max(1, nextAt - now()));
				publish();
			}
		}

		async function refresh() {
			if (disposed || policy === "off") return;
			const current = now();
			if (running && (!visible() || !focused())) {
				abort("visibility");
				return;
			}
			if (running) return;
			if (current < nextAt) {
				schedule(nextAt - current);
				return;
			}
			await runDue();
		}

		function setPolicy(value, activatedConsent, serverIntervalMilliseconds = 0) {
			if (!Object.hasOwn(policies, value)) throw new TypeError("invalid Viewer monitoring policy");
			if (value === "off") {
				stop("local_policy");
				return;
			}
			if (!validConsentResponse(activatedConsent, Math.floor(now() / 1000))) throw new TypeError("invalid Viewer monitoring consent");
			if (!Number.isSafeInteger(serverIntervalMilliseconds) || serverIntervalMilliseconds < 0 || serverIntervalMilliseconds > dayMilliseconds) throw new TypeError("invalid Viewer monitoring Server interval");
			clearTimer();
			abort("local_policy");
			policy = value;
			consent = Object.freeze({...activatedConsent});
			intervalMilliseconds = Math.max(policies[value].intervalMilliseconds, serverIntervalMilliseconds);
			nextAt = now() + intervalMilliseconds;
			reason = "waiting";
			lastResult = null;
			schedule(intervalMilliseconds);
			publish();
		}

		function stop(stopReason = "local_policy") {
			clearTimer();
			abort(stopReason);
			policy = "off";
			consent = null;
			nextAt = 0;
			intervalMilliseconds = 0;
			reason = stopReason;
			publish();
		}

		function dispose() {
			disposed = true;
			clearTimer();
			abort("dispose");
			policy = "off";
			consent = null;
			nextAt = 0;
			intervalMilliseconds = 0;
			reason = "disposed";
		}

		publish();
		return Object.freeze({setPolicy, stop, refresh, dispose, snapshot});
	}

	globalThis.OpenFieldViewerRelayMonitor = Object.freeze({schemaVersion, policies, validConsentResponse, validProbeReceipt, reserveBudget, createController});
})();
