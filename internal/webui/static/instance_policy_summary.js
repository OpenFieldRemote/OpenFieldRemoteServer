(() => {
	"use strict";

	const capabilityOrder = Object.freeze(["screen", "control", "clipboard", "files", "terminal", "ports", "audio", "wake", "power"]);
	const leaseRanks = Object.freeze({ "8h": 1, "7d": 2, "30d": 3, manual: 4 });
	const sessionRanks = Object.freeze({ "30m": 1, "1h": 2, "4h": 3, manual: 4 });
	const policyKeys = Object.freeze(["allowedCapabilities", "configured", "deviceId", "enforced", "maxSessionDuration", "maxTrustLease", "revision", "updatedAt", "updatedBy"]);
	const acknowledgementKeys = Object.freeze(["acceptedAt", "deviceId", "effectiveCapabilities", "effectiveMaxSessionDuration", "effectiveMaxTrustLease", "policyExpiresAt", "policyKeyId", "revision", "signature", "state", "version"]);

	function exactKnownKeys(value, allowed) {
		if (!value || typeof value !== "object" || Array.isArray(value)) return false;
		return Object.keys(value).every(key => allowed.includes(key));
	}

	function validID(value) {
		return typeof value === "string" && value.length >= 3 && value.length <= 128 && /^[A-Za-z0-9][A-Za-z0-9._:-]*$/u.test(value);
	}

	function validCapabilities(value, allowEmpty) {
		return Array.isArray(value) && (allowEmpty || value.length > 0) && value.length <= capabilityOrder.length &&
			value.every((capability, index) => capabilityOrder.includes(capability) && capability === capabilityOrder.filter(item => value.includes(item))[index]);
	}

	function validPolicy(policy, deviceID) {
		if (!exactKnownKeys(policy, policyKeys) || policy.deviceId !== deviceID || typeof policy.configured !== "boolean" ||
			typeof policy.enforced !== "boolean" || !Number.isSafeInteger(policy.revision) || policy.revision < 1 ||
			!validCapabilities(policy.allowedCapabilities, true)) return false;
		if (!policy.configured) {
			return !policy.enforced && policy.revision === 1 && policy.maxTrustLease === "" && policy.maxSessionDuration === "" &&
				policy.allowedCapabilities.length === 0 && policy.updatedAt == null && policy.updatedBy === "";
		}
		if (typeof policy.updatedAt !== "string" || !policy.updatedAt || !validID(policy.updatedBy)) return false;
		if (!policy.enforced) return policy.maxTrustLease === "" && policy.maxSessionDuration === "" && policy.allowedCapabilities.length === 0;
		return leaseRanks[policy.maxTrustLease] > 0 && sessionRanks[policy.maxSessionDuration] > 0 && validCapabilities(policy.allowedCapabilities, false);
	}

	function validAcknowledgement(acknowledgement, deviceID) {
		if (acknowledgement == null) return true;
		if (!exactKnownKeys(acknowledgement, acknowledgementKeys) || acknowledgement.deviceId !== deviceID ||
			acknowledgement.version !== 2 || !Number.isSafeInteger(acknowledgement.revision) || acknowledgement.revision < 1 ||
			!Number.isSafeInteger(acknowledgement.acceptedAt) || acknowledgement.acceptedAt <= 0 ||
			!Number.isSafeInteger(acknowledgement.policyExpiresAt) || acknowledgement.policyExpiresAt <= acknowledgement.acceptedAt ||
			!["enforced", "removed"].includes(acknowledgement.state) || leaseRanks[acknowledgement.effectiveMaxTrustLease] <= 0 ||
			typeof acknowledgement.policyKeyId !== "string" || !/^ed25519-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/u.test(acknowledgement.policyKeyId) ||
			typeof acknowledgement.signature !== "string" || !/^[A-Za-z0-9_-]{85}[AQgw]$/u.test(acknowledgement.signature)) return false;
		const capabilities = acknowledgement.effectiveCapabilities ?? [];
		return sessionRanks[acknowledgement.effectiveMaxSessionDuration] > 0 && validCapabilities(capabilities, true);
	}

	function acknowledgementWithinPolicy(acknowledgement, policy) {
		if (acknowledgement.state !== "enforced") return false;
		if (leaseRanks[acknowledgement.effectiveMaxTrustLease] > leaseRanks[policy.maxTrustLease] ||
			sessionRanks[acknowledgement.effectiveMaxSessionDuration] > sessionRanks[policy.maxSessionDuration]) return false;
		return acknowledgement.effectiveCapabilities.every(capability => policy.allowedCapabilities.includes(capability));
	}

	function policyVariant(policy) {
		if (!policy.enforced) return "removed";
		return `enforced:${policy.maxTrustLease}:${policy.maxSessionDuration}:${policy.allowedCapabilities.join("+")}`;
	}

	function freezeRow(kind, label, value, detail, mode) {
		return Object.freeze({ kind, label, value, detail, mode });
	}

	function resolve(devices, nowSeconds) {
		if (!Array.isArray(devices) || devices.length > 100000 || !Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) return null;
		const seen = new Set();
		const variants = new Set();
		const counts = {
			active: 0, revoked: 0, online: 0, unmanaged: 0, enforced: 0, removed: 0,
			confirmed: 0, waiting: 0, revisionDrift: 0, expired: 0, contradiction: 0,
		};
		for (const device of devices) {
			if (!device || typeof device !== "object" || Array.isArray(device) || !validID(device.id) || seen.has(device.id) ||
				!["active", "revoked"].includes(device.status) || typeof device.online !== "boolean" ||
				!validPolicy(device.teamTrustPolicy, device.id) || !validAcknowledgement(device.teamTrustPolicyAck, device.id)) return null;
			seen.add(device.id);
			if (device.status === "revoked") {
				counts.revoked += 1;
				continue;
			}
			counts.active += 1;
			if (device.online) counts.online += 1;
			const policy = device.teamTrustPolicy;
			const acknowledgement = device.teamTrustPolicyAck;
			if (!policy.configured) {
				counts.unmanaged += 1;
				continue;
			}
			variants.add(policyVariant(policy));
			if (policy.enforced) counts.enforced += 1;
			else counts.removed += 1;
			if (!acknowledgement) {
				counts.waiting += 1;
				continue;
			}
			if (acknowledgement.revision !== policy.revision) {
				counts.revisionDrift += 1;
				continue;
			}
			if (acknowledgement.policyExpiresAt <= nowSeconds) {
				counts.expired += 1;
				continue;
			}
			if (policy.enforced) {
				if (acknowledgement.state !== "enforced") counts.contradiction += 1;
				else if (acknowledgementWithinPolicy(acknowledgement, policy)) counts.confirmed += 1;
				else counts.contradiction += 1;
			} else if (acknowledgement.state === "removed") counts.confirmed += 1;
			else counts.contradiction += 1;
		}
		counts.desiredVariants = variants.size;
		const managed = counts.enforced + counts.removed;
		const gaps = counts.waiting + counts.revisionDrift + counts.expired + counts.contradiction;
		if (managed !== counts.confirmed + gaps) return null;
		const mode = counts.active === 0 ? "empty" : gaps > 0 ? "attention"
			: counts.unmanaged > 0 || counts.desiredVariants > 1 ? "review" : "ready";
		const label = ({ empty: "暂无活动设备", attention: "存在证据缺口", review: "存在多种边界", ready: "快照可核对" })[mode];
		const rows = Object.freeze([
			freezeRow("coverage", "中心期望覆盖", `${managed} / ${counts.active}`, `未纳管 ${counts.unmanaged} 台；已撤销 ${counts.revoked} 台不进入分母`, counts.unmanaged ? "review" : "neutral"),
			freezeRow("desired", "期望策略组合", `${counts.desiredVariants} 种`, `执行上限 ${counts.enforced} 台；显式移除 ${counts.removed} 台`, counts.desiredVariants > 1 ? "review" : "neutral"),
			freezeRow("evidence", "同修订交集快照", `${counts.confirmed} 台`, "快照不证明 Host 当前仍执行", "neutral"),
			freezeRow("gaps", "待核对证据", `${gaps} 台`, `无回执 ${counts.waiting} · 修订漂移 ${counts.revisionDrift} · 已过期 ${counts.expired} · 矛盾 ${counts.contradiction}`, gaps ? "attention" : "neutral"),
			freezeRow("online", "当前在线上下文", `${counts.online} / ${counts.active}`, "在线只表示目录状态，不改变回执结论，也不会触发探测", "neutral"),
		]);
		return Object.freeze({
			schemaVersion: 1,
			mode,
			label,
			summary: counts.active === 0 ? "当前响应中没有活动设备。" : `当前可见 ${counts.active} 台活动设备，${managed} 台有中心期望，${gaps} 台需要核对证据。`,
			counts: Object.freeze({ ...counts }),
			rows,
			boundary: "只汇总当前已验证设备响应中的匿名数量。Agent 回执是接受时的受签交集快照，不是当前合规率、持续执行证明或自动修复依据。",
		});
	}

	globalThis.OpenFieldInstancePolicySummary = Object.freeze({ resolve, capabilityOrder });
})();
