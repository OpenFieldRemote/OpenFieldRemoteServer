(() => {
	"use strict";

	const states = Object.freeze({
		installed: Object.freeze({
			state: "installed",
			label: "已作为应用运行",
			detail: "当前窗口使用独立应用外观；远程目录、登录与会话仍只在联网后读取。",
			action: "已在应用窗口中",
			enabled: false,
		}),
		insecure: Object.freeze({
			state: "insecure",
			label: "安装需要安全来源",
			detail: "请通过 HTTPS 打开公开部署；localhost 仅用于本机开发与验证。",
			action: "当前来源不可安装",
			enabled: false,
		}),
		ready: Object.freeze({
			state: "ready",
			label: "可安装到此设备",
			detail: "点击后由浏览器确认；安装不会复制账号、设备目录或远程文件。",
			action: "安装控制端",
			enabled: true,
		}),
		browser: Object.freeze({
			state: "browser",
			label: "可从浏览器菜单安装",
			detail: "浏览器未开放页内安装按钮；可使用“安装应用”或“添加到主屏幕”。",
			action: "等待浏览器安装入口",
			enabled: false,
		}),
	});

	function resolve(input) {
		if (!input || typeof input !== "object" || Array.isArray(input) ||
			Object.keys(input).sort().join(",") !== "installed,promptAvailable,secureContext" ||
			typeof input.installed !== "boolean" || typeof input.promptAvailable !== "boolean" || typeof input.secureContext !== "boolean") return null;
		if (input.installed) return states.installed;
		if (!input.secureContext) return states.insecure;
		return input.promptAvailable ? states.ready : states.browser;
	}

	globalThis.OpenFieldWebInstall = Object.freeze({ resolve });
})();
