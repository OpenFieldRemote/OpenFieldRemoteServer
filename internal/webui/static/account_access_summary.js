(() => {
	"use strict";

	const boundary = "中心角色只给出目录与操作上限；Host 本机信任、单次 SessionGrant 与当前有效能力仍分别校验。";
	const records = Object.freeze({
		owner: Object.freeze({
			role: "owner", label: "所有者",
			directory: "全实例设备目录",
			remote: "可按 Host 与会话授权申请查看或控制",
			settings: "管理实例名称、成员与策略、本人安全和设备身份",
			boundary,
		}),
		admin: Object.freeze({
			role: "admin", label: "管理员",
			directory: "全实例设备目录",
			remote: "可按 Host 与会话授权申请查看或控制",
			settings: "查看实例；管理成员与策略、本人安全和设备身份",
			boundary,
		}),
		member: Object.freeze({
			role: "member", label: "操作员",
			directory: "仅已分配的设备与设备组",
			remote: "按逐设备 view / control 上限申请连接",
			settings: "查看实例；管理本人安全和控制身份",
			boundary,
		}),
		auditor: Object.freeze({
			role: "auditor", label: "审计员",
			directory: "仅已分配的审计范围",
			remote: "不提供远控连接入口",
			settings: "查看实例与本人账号安全",
			boundary,
		}),
	});
	const roles = Object.freeze(Object.keys(records));

	function frozenCopy(record) {
		return Object.freeze({
			role: record.role,
			label: record.label,
			directory: record.directory,
			remote: record.remote,
			settings: record.settings,
			boundary: record.boundary,
		});
	}

	function resolve(input) {
		if (!input || typeof input !== "object" || Array.isArray(input)) return null;
		if (Object.keys(input).sort().join(",") !== "authenticated,authenticationRequired,role") return null;
		if (typeof input.authenticated !== "boolean" || typeof input.authenticationRequired !== "boolean" || typeof input.role !== "string") return null;
		if (!input.authenticated) return frozenCopy({
			role: "signed-out", label: "未登录", directory: "不可用", remote: "不可用", settings: "登录后重新计算", boundary,
		});
		if (!input.authenticationRequired) return frozenCopy({
			role: "local-development", label: "本地开发所有者语义",
			directory: "当前本地开发实例",
			remote: "可发起开发连接；仍需 Host 与会话授权",
			settings: "本地开发界面可用；没有持久账号或登录 Cookie",
			boundary,
		});
		const record = records[input.role];
		if (record) return frozenCopy(record);
		return frozenCopy({
			role: "unknown", label: "角色不可验证", directory: "不推断可见范围", remote: "不提供远控入口", settings: "重新登录后再计算", boundary,
		});
	}

	globalThis.OpenFieldAccountAccessSummary = Object.freeze({ resolve, roles });
})();
