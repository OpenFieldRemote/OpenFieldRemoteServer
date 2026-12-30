(() => {
	"use strict";

	const providerIDPattern = /^[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?$/u;

	function validProviderID(value) {
		return typeof value === "string" && value.length >= 1 && value.length <= 32 && providerIDPattern.test(value);
	}

	function validResponse(value, selection = false) {
		const keys = selection ? "activeProviderId,changed,providers,revision,schemaVersion" : "activeProviderId,providers,revision,schemaVersion";
		if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).sort().join(",") !== keys ||
			value.schemaVersion !== 1 || !validProviderID(value.activeProviderId) || !Number.isSafeInteger(value.revision) || value.revision < 1 ||
			!Array.isArray(value.providers) || value.providers.length < 1 || value.providers.length > 4 ||
			selection && typeof value.changed !== "boolean") return false;
		let previous = "", active = 0;
		for (const provider of value.providers) {
			if (!provider || typeof provider !== "object" || Array.isArray(provider) || Object.keys(provider).sort().join(",") !== "active,providerId" ||
				!validProviderID(provider.providerId) || typeof provider.active !== "boolean" || provider.providerId <= previous ||
				provider.active !== (provider.providerId === value.activeProviderId)) return false;
			previous = provider.providerId;
			if (provider.active) active += 1;
		}
		return active === 1;
	}

	function validPoolResponse(value) {
		return validResponse(value, false);
	}

	function validSelectionResponse(value) {
		return validResponse(value, true);
	}

	function resolve(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== "response,role" ||
			!["owner", "admin"].includes(input.role) || !validPoolResponse(input.response)) return null;
		const providers = input.response.providers.map(provider => Object.freeze({
			providerId: provider.providerId,
			active: provider.active,
			label: provider.active ? `${provider.providerId}（当前）` : provider.providerId,
		}));
		return Object.freeze({
			mode: providers.length > 1 ? "manual" : "single",
			label: `活动节点：${input.response.activeProviderId}（${providers.length} 个可选 · r${input.response.revision}）`,
			boundary: providers.length > 1
				? "只影响之后的新建、重协商、恢复与凭据续期；当前会话不会被主动断开。系统不会根据检查样本、熔断或错误自动切换。"
				: "部署只声明了一个 Relay Provider；不能从页面推断区域冗余，也不会自动发现其他节点。",
			activeProviderId: input.response.activeProviderId,
			revision: input.response.revision,
			providers: Object.freeze(providers),
		});
	}

	function selectionBody(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).sort().join(",") !== "providerId,revision,role" ||
			!["owner", "admin"].includes(input.role) || !validProviderID(input.providerId) || !Number.isSafeInteger(input.revision) || input.revision < 1) return null;
		return Object.freeze({providerId: input.providerId, expectedRevision: input.revision});
	}

	globalThis.OpenFieldRelayProviderPool = Object.freeze({resolve, selectionBody, validPoolResponse, validSelectionResponse});
})();
