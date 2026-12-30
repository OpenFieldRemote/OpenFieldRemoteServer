(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldScreenDecodeGuard = api;
})(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const decodeTimeoutMilliseconds = 2500;

	function frozenResult(status, value, error) {
		const result = { status };
		if (status === "success") result.value = value;
		if (status === "error") result.error = error;
		return Object.freeze(result);
	}

	function safely(callback, value) {
		try { callback?.(value); } catch { /* Cleanup callbacks cannot replace the decode result. */ }
	}

	function run(operation, options = {}) {
		if (typeof operation !== "function") return Promise.reject(new TypeError("decode operation is required"));
		const timeoutMilliseconds = options.timeoutMilliseconds ?? decodeTimeoutMilliseconds;
		if (!Number.isSafeInteger(timeoutMilliseconds) || timeoutMilliseconds < 1 || timeoutMilliseconds > 10000) {
			return Promise.reject(new RangeError("decode timeout is invalid"));
		}
		const setTimer = options.setTimer || setTimeout;
		const clearTimer = options.clearTimer || clearTimeout;
		const isCurrent = typeof options.isCurrent === "function" ? options.isCurrent : () => true;
		const dispose = typeof options.dispose === "function" ? options.dispose : () => {};
		const abandon = typeof options.abandon === "function" ? options.abandon : () => {};

		return new Promise(resolve => {
			let settled = false;
			let timer = 0;
			const finish = result => {
				if (settled) return false;
				settled = true;
				safely(clearTimer, timer);
				resolve(result);
				return true;
			};
			timer = setTimer(() => {
				if (!finish(frozenResult("timeout"))) return;
				safely(abandon);
				safely(options.onTimeout);
			}, timeoutMilliseconds);

			Promise.resolve().then(operation).then(value => {
				if (settled) {
					safely(dispose, value);
					return;
				}
				let current = false;
				try { current = isCurrent() === true; }
				catch (error) {
					safely(dispose, value);
					finish(frozenResult("error", undefined, error));
					return;
				}
				if (!current) {
					safely(dispose, value);
					finish(frozenResult("stale"));
					return;
				}
				finish(frozenResult("success", value));
			}, error => {
				if (!settled) finish(frozenResult("error", undefined, error));
			});
		});
	}

	return Object.freeze({ decodeTimeoutMilliseconds, run });
});
