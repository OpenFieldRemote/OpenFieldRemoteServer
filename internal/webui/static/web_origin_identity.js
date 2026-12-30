(() => {
	"use strict";

	function canonicalOrigin(value) {
		if (typeof value !== "string" || value.length < 1 || value.length > 255) return null;
		let parsed;
		try {
			parsed = new URL(value);
		} catch {
			return null;
		}
		if (parsed.origin !== value || (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
			parsed.username !== "" || parsed.password !== "" || parsed.pathname !== "/" ||
			parsed.search !== "" || parsed.hash !== "") return null;
		return parsed;
	}

	function loopbackHost(hostname) {
		return hostname === "localhost" || hostname === "[::1]" || /^127(?:\.[0-9]{1,3}){3}$/.test(hostname);
	}

	function validInstance(value) {
		if (!value || typeof value !== "object" || Array.isArray(value) ||
			Object.keys(value).sort().join(",") !== "id,lineageId,name" ||
			typeof value.id !== "string" || typeof value.name !== "string" ||
			(value.lineageId !== null && (typeof value.lineageId !== "string" || !/^ofi-[A-Za-z0-9_-]{32}$/.test(value.lineageId)))) return false;
		const idLength = Array.from(value.id).length;
		const nameLength = Array.from(value.name).length;
		return idLength >= 1 && idLength <= 192 && nameLength >= 1 && nameLength <= 80 &&
			value.id === value.id.trim() && value.name === value.name.trim() &&
			!(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value.id)) &&
			!(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value.name));
	}

	function resolve(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) ||
			Object.keys(input).sort().join(",") !== "configVerified,instance,origin,secureContext,standalone" ||
			typeof input.configVerified !== "boolean" || typeof input.origin !== "string" ||
			typeof input.secureContext !== "boolean" || typeof input.standalone !== "boolean" ||
			(input.configVerified ? !validInstance(input.instance) : input.instance !== null)) return null;
		const parsed = canonicalOrigin(input.origin);
		if (!parsed) return null;
		const sourceSecure = input.secureContext && (parsed.protocol === "https:" || (parsed.protocol === "http:" && loopbackHost(parsed.hostname)));
		const instanceName = input.configVerified ? input.instance.name : "";
		const instanceLineageId = input.configVerified ? input.instance.lineageId : null;
		let state = "browser";
		let label = "浏览器地址栏是当前来源边界";
		let detail = input.configVerified
			? "当前实例自报为“" + instanceName + "”；" + (instanceLineageId ? "谱系 ID 只用于比较备份/恢复连续性；" : "本机 Agent 身份由设备 pin 单独核验；") + "来源地址仍是网络边界。"
			: "安装后，独立窗口会持续显示这个来源；安装不会复制账号或信任状态。";
		let verified = false;
		if (!sourceSecure) {
			state = "insecure";
			label = "来源不满足安装安全边界";
			detail = "公开部署必须使用 HTTPS；只有明确的本机回环地址允许 HTTP 开发例外。";
		} else if (input.standalone && !input.configVerified) {
			state = "checking";
			label = "尚未采用当前来源配置";
			detail = "独立窗口正在读取本次服务配置；在成功前不会把旧页面状态当作在线证明。";
		} else if (input.standalone) {
			state = "verified";
			label = instanceName + " · 本次启动已采用配置";
			detail = "实例名由当前部署自报；" + (instanceLineageId ? "谱系 ID 可比较备份/恢复连续性，但不是签名或唯一在线节点证明；" : "Agent 身份仍由设备 pin 核验；") + "来源地址才是本窗口的网络边界。";
			verified = true;
		}
		return Object.freeze({
			detail,
			instanceName,
			instanceLineageId,
			label,
			origin: parsed.origin,
			state,
			verified,
			visible: input.standalone,
		});
	}

	globalThis.OpenFieldWebOriginIdentity = Object.freeze({ resolve });
})();
