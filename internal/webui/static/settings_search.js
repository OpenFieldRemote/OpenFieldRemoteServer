(() => {
	"use strict";

	const records = Object.freeze([
		Object.freeze({ key: "instance-card", access: "instance-card", category: "instance", surface: "settings", target: "instance-card", anchor: "instance-card", title: "实例与账号", terms: "实例名称 部署谱系 谱系ID 备份恢复 连续性 当前账号 认证状态 会话策略 控制面 拓扑 恢复 扩容 account instance lineage continuity" }),
		Object.freeze({ key: "relay-provider-selection", access: "account-center-relay-selection", category: "instance", surface: "account_center", target: "account-center-service", anchor: "account-center-relay-selection", title: "新会话 Relay Provider", terms: "中继 节点 选择 切换 活动 Provider 新会话 重协商 恢复 凭据续期 relay provider selection failover" }),
		Object.freeze({ key: "relay-server-monitor", access: "account-center-relay-monitor-title", category: "instance", surface: "account_center", target: "account-center-service", anchor: "account-center-relay-monitor-title", title: "Server 视角 Relay 周期监控", terms: "中继 周期 健康 监控 窗口 样本 可用性 SLO Server 调度 部署 relay monitor availability" }),
		Object.freeze({ key: "relay-agent-evidence", access: "account-center-relay-agent-monitor-title", category: "instance", surface: "account_center", target: "account-center-service", anchor: "account-center-relay-agent-monitor-title", title: "Agent 视角 Relay 证据", terms: "中继 Agent Host 本机 同意 匿名 网络视角 证据 贡献 relay evidence consent" }),
		Object.freeze({ key: "relay-viewer-evidence", access: "account-center-relay-viewer-monitor-policy", category: "instance", surface: "account_center", target: "account-center-service", anchor: "account-center-relay-viewer-monitor-policy", title: "本页 Viewer 证据贡献", terms: "中继 Viewer 浏览器 本页 贡献频率 关闭 低频 标准 前台 聚焦 内存 证据 relay monitor policy" }),
		Object.freeze({ key: "relay-evidence-matrix", access: "account-center-relay-evidence-matrix-title", category: "instance", surface: "account_center", target: "account-center-service", anchor: "account-center-relay-evidence-matrix-title", title: "Relay 三视角证据核对", terms: "中继 Server Agent Viewer 三视角 revision 核对 分母 SLO 证据 relay matrix" }),
		Object.freeze({ key: "relay-alert-notification", access: "account-center-relay-monitor-alert-title", category: "instance", surface: "account_center", target: "account-center-service", anchor: "account-center-relay-monitor-alert-title", title: "Relay 告警与外部运维通知", terms: "中继 告警 状态转换 外部 运维 通知 webhook 交付 游标 静音 重放 relay alert operations notification" }),
		Object.freeze({ key: "relay-manual-diagnostics", access: "account-center-relay-probe", category: "instance", surface: "account_center", target: "account-center-service", anchor: "account-center-relay-probe", title: "Relay 与 TURN 人工检查", terms: "中继 人工 合成检查 TURN 数据面 浏览器 allocation 回显 限频 熔断 诊断 probe relay turn diagnostics" }),
		Object.freeze({ key: "web-install-card", access: "web-install-card", category: "instance", surface: "settings", target: "web-install-card", anchor: "web-install-card", title: "安装 Web 控制端", terms: "安装 应用 程序坞 主屏幕 桌面 实例身份 部署谱系 谱系ID 备份恢复 连续性 自报名称 来源 地址 在线 核验 在线核验 PWA origin instance identity lineage continuity freshness online web install" }),
		Object.freeze({ key: "proxy-card", access: "proxy-card", category: "instance", surface: "settings", target: "proxy-card", anchor: "proxy-card", title: "代理与公开入口", terms: "可信代理 来源地址 HTTPS TLS 反向代理 网络 proxy ingress" }),
		Object.freeze({ key: "security-notification-card", access: "security-notification-card", category: "instance", surface: "settings", target: "security-notification-card", anchor: "security-notification-card", title: "安全通知", terms: "通知 webhook 签名 告警 security notification" }),
		Object.freeze({ key: "team-management-card", access: "team-management-card", category: "team", surface: "settings", target: "team-management-card", anchor: "team-management-card", title: "团队与权限", terms: "成员 邀请 角色 scope 权限组 授权 安全重置 擦除 影响预览 假名化 留存 数据权利 team member role invitation erasure preview retention" }),
		Object.freeze({ key: "evidence-trust-card", access: "evidence-trust-card", category: "security", surface: "settings", target: "evidence-trust-card", anchor: "evidence-trust-card", title: "签名证据信任", terms: "账号清单 签名 回执 信任密钥 轮换 证据 inventory audit receipt trust key" }),
		Object.freeze({ key: "instance-policy-summary-card", access: "instance-policy-summary-card", category: "team", surface: "settings", target: "instance-policy-summary-card", anchor: "instance-policy-summary-card", title: "实例策略覆盖与证据", terms: "实例 设备群 跨策略 汇总 中心期望 Agent 回执 交集 快照 修订 漂移 过期 未纳管 组合 匿名 fleet policy coverage evidence receipt drift" }),
		Object.freeze({ key: "policy-template-card", access: "policy-template-card", category: "team", surface: "settings", target: "policy-template-card", anchor: "policy-template-card", title: "实例策略模板", terms: "模板 预设 批量策略 表单 持久 修订 并发 填入 template preset policy revision" }),
		Object.freeze({ key: "team-policy-batch-card", access: "team-policy-batch-card", category: "team", surface: "settings", target: "team-policy-batch-card", anchor: "team-policy-batch-card", title: "设备策略批量变更", terms: "策略 设备上限 会话时长 批量 审批 plan policy batch" }),
		Object.freeze({ key: "account-security-overview-card", access: "account-security-overview-card", category: "security", surface: "settings", target: "account-security-overview-card", anchor: "account-security-overview-card", title: "账号保护总览", terms: "登录保护 控制身份 授权范围 安全建议 overview" }),
		Object.freeze({ key: "account-security-activity-card", access: "account-security-activity-card", category: "security", surface: "settings", target: "account-security-activity-card", anchor: "account-security-activity-card", title: "我的账号安全活动", terms: "登录 确认 凭据 管理员动作 时间线 activity" }),
		Object.freeze({ key: "remote-activity-card", access: "remote-activity-card", category: "security", surface: "settings", target: "remote-activity-card", anchor: "remote-activity-card", title: "远控访问记录", terms: "远程控制 成功 拒绝 主机 访问历史 remote access history" }),
		Object.freeze({ key: "reauthentication-card", access: "reauthentication-card", category: "security", surface: "settings", target: "reauthentication-card", anchor: "reauthentication-card", title: "近期身份确认", terms: "重新认证 当前密码 Passkey TOTP 企业身份 reauthentication" }),
		Object.freeze({ key: "password-card", access: "password-card", category: "security", surface: "settings", target: "password-card", anchor: "password-card", title: "账号密码", terms: "修改密码 撤销登录会话 password credential" }),
		Object.freeze({ key: "recovery-code-card", access: "recovery-code-card", category: "security", surface: "settings", target: "recovery-code-card", anchor: "recovery-code-card", title: "账号恢复码", terms: "恢复代码 单次代码 灾备 recovery code" }),
		Object.freeze({ key: "totp-card", access: "totp-card", category: "security", surface: "settings", target: "totp-card", anchor: "totp-card", title: "认证器与强认证", terms: "动态验证码 二次验证 MFA OTP RFC6238 authenticator" }),
		Object.freeze({ key: "passkey-card", access: "passkey-card", category: "security", surface: "settings", target: "passkey-card", anchor: "passkey-card", title: "Passkey 登录", terms: "通行密钥 WebAuthn 抗钓鱼 生物识别 passkey" }),
		Object.freeze({ key: "oidc-card", access: "oidc-card", category: "security", surface: "settings", target: "oidc-card", anchor: "oidc-card", title: "企业 OIDC 登录", terms: "SSO 单点登录 issuer subject 企业身份 oidc" }),
		Object.freeze({ key: "login-session-card", access: "login-session-card", category: "security", surface: "settings", target: "login-session-card", anchor: "login-session-card", title: "登录设备与会话", terms: "浏览器 原生任务 服务器强制范围 登录设备 撤销会话 session device logout native scope" }),
		Object.freeze({ key: "account-inventory-card", access: "account-inventory-card", category: "security", surface: "settings", target: "account-inventory-card", anchor: "account-inventory-card", title: "账号数据清单", terms: "导出 私密文件 数据副本 原生会话 权限范围 operation scope inventory export privacy 签名 公钥 离线验证 trusted key" }),
		Object.freeze({ key: "viewer-identity-card", access: "viewer-identity-card", category: "identity", surface: "settings", target: "viewer-identity-card", anchor: "viewer-identity-card", title: "本机控制身份", terms: "控制端 密钥 指纹 登记 轮换 viewer identity fingerprint" }),
		Object.freeze({ key: "enrollment-card", access: "enrollment-card", category: "identity", surface: "settings", target: "enrollment-card", anchor: "enrollment-card", title: "Agent 加入令牌", terms: "被控端 主机 注册 设备身份 一次性令牌 enrollment agent host token" }),
	]);

	const keys = Object.freeze(records.map(record => record.key));
	const access = Object.freeze(records.map(record => Object.freeze({ key: record.key, target: record.access, surface: record.surface })));
	const categories = Object.freeze(["instance", "team", "security", "identity"]);

	function normalize(value) {
		if (typeof value !== "string") return "";
		let normalized = value.slice(0, 80);
		try {
			normalized = normalized.normalize("NFKC");
		} catch {
			// Older embedded engines may not expose Unicode normalization.
		}
		return normalized.trim().toLocaleLowerCase("zh-CN");
	}

	function search(query, allowedKeys) {
		const normalized = normalize(query);
		if (!normalized || (!Array.isArray(allowedKeys) && !(allowedKeys instanceof Set))) return [];
		const allowed = new Set(allowedKeys);
		const tokens = normalized.split(/\s+/u).filter(Boolean);
		const matches = [];
		for (const [index, record] of records.entries()) {
			if (!allowed.has(record.key)) continue;
			const title = normalize(record.title);
			const haystack = normalize(`${record.title} ${record.terms}`);
			if (!haystack.includes(normalized) && !tokens.every(token => haystack.includes(token))) continue;
			const rank = title === normalized ? 0
				: title.includes(normalized) ? 1
					: tokens.every(token => title.includes(token)) ? 2
						: haystack.includes(normalized) ? 3 : 4;
			matches.push({ index, rank, record });
		}
		return matches.sort((left, right) => left.rank - right.rank || left.index - right.index).slice(0, 8).map(({ record }) =>
			Object.freeze({ anchor: record.anchor, category: record.category, key: record.key, surface: record.surface, target: record.target, title: record.title }));
	}

	// navigationIndex is deliberately independent of the DOM and result
	// content. It gives the settings surface one predictable, wraparound list
	// order on desktop and mobile without learning or persisting the query.
	function navigationIndex(count, current, key) {
		if (!Number.isSafeInteger(count) || count < 1 || !Number.isSafeInteger(current) || current < 0 || current >= count) return -1;
		switch (key) {
		case "ArrowDown": return (current + 1) % count;
		case "ArrowUp": return (current - 1 + count) % count;
		case "Home": return 0;
		case "End": return count - 1;
		default: return -1;
		}
	}

	globalThis.OpenFieldSettingsSearch = Object.freeze({ search, navigationIndex, keys, access, categories });
})();
