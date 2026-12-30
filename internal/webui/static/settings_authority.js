(() => {
	"use strict";

	const records = Object.freeze([
		Object.freeze({ target: "instance-card", authority: "全角色可查看；owner 可改实例名；部署谱系 ID 不可在线修改；本人可退出", scope: "当前自托管实例、备份/恢复谱系与当前浏览器登录", gate: "改名需 owner、同源与 CSRF；谱系 ID 只比较数据连续性，不认证运营者或唯一在线节点", persistence: "实例名和谱系 ID 数据库持久；备份/恢复保留谱系；登录会话 12 小时或服务重启失效" }),
		Object.freeze({ key: "relay-provider-selection", target: "account-center-service", authority: "owner / admin 可选择并提交；部署运维者定义可用 Provider 池", scope: "当前实例之后的新建、重协商、恢复和凭据续期会话", gate: "提交需近期认证、同源、CSRF 和当前 revision；运行样本、熔断与页面状态都不能代替人工选择", persistence: "活动 Provider revision 由 Server 持久化；当前会话不断开且不会自动故障转移" }),
		Object.freeze({ key: "relay-server-monitor", target: "account-center-service", authority: "部署运维者配置调度；owner / admin 在页面只读", scope: "当前 Server 网络位置对每个已配置 Provider 的独立周期样本与 24 小时窗口", gate: "只有部署显式启用才运行；结果不建立 Host 或 Viewer 网络结论，也不触发 Provider 切换", persistence: "有界样本、窗口与状态转换由 Server 持久化；刷新页面不创建样本" }),
		Object.freeze({ key: "relay-agent-evidence", target: "account-center-service", authority: "每台 Host 的本机操作者先同意；部署运维者配置能力；owner / admin 只读聚合", scope: "已同意 Agent 所在网络的匿名 Relay 视角；不代表设备目录、Server 或 Viewer", gate: "本机同意、Agent 预算、Server 独立预算与 exact schema 均需满足；不与 Server SLO 混算", persistence: "同意保留在 Host 本机；Server 仅持久有界匿名证据，不向页面返回设备列表" }),
		Object.freeze({ key: "relay-viewer-evidence", target: "account-center-service", authority: "当前 owner / admin 可为当前账号中心页面启用", scope: "当前浏览器、当前登录账号和当前 Viewer 网络的一次性前台证据贡献", gate: "启用需近期认证；仅页面可见且窗口聚焦时运行，并同时受本机和 Server 独立预算限制", persistence: "能力只留在本页内存；8 小时、刷新、退出或换号即失效，每次打开默认关闭" }),
		Object.freeze({ key: "relay-evidence-matrix", target: "account-center-service", authority: "owner / admin 只读；三份原始证据仍分别由 Server、Agent 与 Viewer 边界决定", scope: "同一 Provider revision 下三种网络视角各自的状态、可用率、覆盖与证据充分性", gate: "每份响应必须独立通过 exact schema；不同调度、预算、样本群体和分母不得合并", persistence: "页面只计算当前三份只读快照；不新增 SLO、告警、根因、建议或自动故障转移" }),
		Object.freeze({ key: "relay-alert-notification", target: "account-center-service", authority: "部署运维者配置通知；owner / admin 只读状态与有界时间线", scope: "当前实例 Server 周期监控的状态转换和隐私最小外部交付", gate: "浏览器不能查看接收地址，也不能测试、重放、确认、静音或据此切换 Provider", persistence: "告警转换与有界交付游标由 Server 持久化；部署配置默认关闭" }),
		Object.freeze({ key: "relay-manual-diagnostics", target: "account-center-service", authority: "owner / admin 可运行", scope: "当前 Server 或当前浏览器网络位置的一次人工合成、TURN 数据面检查", gate: "需要近期认证并受独立限频；检查会调用 Provider、可能产生少量流量，合成检查还可能改变被动熔断状态", persistence: "最近人工样本有界进入实例审计；短期 TURN 凭据只在检查进程或当前浏览器内存中存在" }),
		Object.freeze({ target: "web-install-card", authority: "当前设备上的浏览器用户；实例名与谱系 ID 由当前部署自报", scope: "当前自托管实例标签、备份/恢复谱系、来源地址、启动外观与系统入口", gate: "实例身份须随当前有效配置采用；谱系 ID 不是签名；网络边界仍是 canonical origin；公开部署需要 HTTPS", persistence: "谱系 ID 随实例数据库备份/恢复；浏览器或操作系统管理安装；OpenField 不保存来源核验、安装状态或安装事件" }),
		Object.freeze({ target: "proxy-card", authority: "实例 owner 与部署运维者", scope: "当前实例的 TLS、可信代理与来源地址边界", gate: "页面只读；浏览器不能修改部署密钥或代理信任", persistence: "随 Server 启动配置生效；页面不保存头值或密钥" }),
		Object.freeze({ target: "security-notification-card", authority: "实例 owner 查看；部署运维者配置", scope: "当前实例的隐私最小安全事件投递", gate: "端点与 Token 只能来自 Server 部署环境；页面只读", persistence: "部署配置持久；数据库只保存有界交付游标" }),
		Object.freeze({ target: "team-management-card", authority: "owner / admin；owner 边界另受保护", scope: "当前实例成员、角色、设备 scope、邀请与账号擦除影响计数", gate: "写入与擦除预览都需同源、角色校验和近期确认；预览只读且当前没有执行入口", persistence: "成员与 scope 数据库持久；邀请按固定期限到期；擦除预览只在当前页面内存显示并写入摘要化审计" }),
		Object.freeze({ target: "evidence-trust-card", authority: "owner / admin", scope: "当前实例的审计证据公钥集合与采用记录", gate: "候选必须完整验证；移除密钥需独立确认与近期认证", persistence: "信任集合与回执数据库持久；私钥不进入浏览器" }),
		Object.freeze({ target: "instance-policy-summary-card", authority: "owner / admin 只读；中心期望由既有策略写入者决定，Agent 回执由设备身份签署", scope: "当前已验证设备响应中活动设备的匿名策略覆盖、期望组合与回执证据缺口", gate: "设备目录和每项策略/回执先通过闭集验证；汇总不验签、不探测、不计算合规率，也不能作为自动修复条件", persistence: "页面按当前目录与显式当前秒即时计算；不新增数据库、审计、遥测或浏览器存储" }),
		Object.freeze({ target: "policy-template-card", authority: "owner / admin 可读写", scope: "当前实例最多 32 个策略表单预设；不绑定设备、账号、分组或审批", gate: "写入需近期认证、同源、安全传输、exact schema 与模板 revision；填入不选择目标、不预览、不提交、不联系 Agent", persistence: "名称和策略字段数据库持久；不保存签名、设备修订、审批、回执或执行状态" }),
		Object.freeze({ target: "team-policy-batch-card", authority: "owner / admin；关键采用需不同管理者批准", scope: "选中 Host 的受签团队上限期望", gate: "近期认证、确定性计划、签名及双人审批均须满足", persistence: "中心 revision / 回执持久；Agent 仅采用已验证签名交集" }),
		Object.freeze({ target: "account-security-overview-card", authority: "当前账号本人只读", scope: "本人登录保护、控制身份与授权暴露摘要", gate: "只采用服务端固定 schema；不能从摘要执行写操作", persistence: "当前只读快照；不新增账号或设备记录" }),
		Object.freeze({ target: "account-security-activity-card", authority: "当前账号本人只读", scope: "本人可见的登录、凭据与管理动作时间线", gate: "按当前 Principal 与固定字段过滤；不能查看他人正文", persistence: "服务端有界活动记录；页面不另行保存" }),
		Object.freeze({ target: "remote-activity-card", authority: "当前角色在已授权设备 scope 内只读", scope: "本人当前授权范围内的远控访问历史", gate: "member / auditor 不回看 scope 生效前记录；撤权立即隐藏", persistence: "服务端有界历史；不含控制端名称、IP 或原始 metadata" }),
		Object.freeze({ target: "reauthentication-card", authority: "当前登录账号本人", scope: "当前登录会话的高风险操作确认", gate: "密码、TOTP、Passkey 或企业身份按动作要求验证", persistence: "短期 recent marker；一次性或到期后必须重新确认" }),
		Object.freeze({ target: "password-card", authority: "当前账号本人", scope: "本人密码凭据与现有登录会话", gate: "先完成仍有效的近期确认；服务端 exact schema 校验", persistence: "新验证器持久；成功后撤销现有登录会话" }),
		Object.freeze({ target: "recovery-code-card", authority: "当前账号本人", scope: "本人的一次性账号恢复代码", gate: "生成或轮换需近期确认；明文只展示一次", persistence: "仅保存不可逆验证材料；旧代码立即失效" }),
		Object.freeze({ target: "totp-card", authority: "当前账号本人", scope: "本人的认证器、恢复状态与登录加强", gate: "启用需完成验证码；关闭已启用因子需强近期认证", persistence: "TOTP 配置持久；种子不进入搜索、URL 或审计" }),
		Object.freeze({ target: "passkey-card", authority: "当前账号本人", scope: "本人的 WebAuthn 登录凭据", gate: "登记/撤销需近期认证与浏览器 authenticator ceremony", persistence: "服务端只持久公钥凭据；私钥留在 authenticator" }),
		Object.freeze({ target: "oidc-card", authority: "owner / admin；owner 映射受额外保护", scope: "当前实例企业登录提供方与 subject 映射", gate: "部署 issuer 只读；映射写入需角色、近期认证与 exact subject", persistence: "提供方随部署配置；subject 映射数据库持久" }),
		Object.freeze({ target: "login-session-card", authority: "当前账号本人", scope: "本人当前、单个其他或全部其他登录设备", gate: "撤销由服务端绑定当前 Principal；Cookie 原文永不显示", persistence: "登录会话服务端持久至退出、到期或重启失效" }),
		Object.freeze({ target: "account-inventory-card", authority: "当前账号本人", scope: "本人私密账号资料、凭据状态、登录、原生受限 operation 与授权清单", gate: "导出需近期认证；固定排除密码材料、秘密、原生设备/对象与他人资料；signed v3 仍需独立公钥离线验签", persistence: "按请求生成并下载；页面与服务端不保留导出副本" }),
		Object.freeze({ target: "viewer-identity-card", authority: "当前浏览器中的账号本人", scope: "本浏览器控制身份及其当前账号登记", gate: "私钥不可导出；登记、轮换与撤销受登录和近期认证约束", persistence: "私钥留在 IndexedDB；服务端持久公钥登记" }),
		Object.freeze({ target: "enrollment-card", authority: "owner / admin", scope: "一台新 Agent 加入当前实例", gate: "创建需近期认证、同源与 CSRF；Token 单次且短期有效", persistence: "Token 到期或消费即失效；Agent 身份另行持久" }),
	]);

	const keys = Object.freeze(records.map(record => record.key || record.target));

	function resolve(key, allowedKeys) {
		if (typeof key !== "string" || (!Array.isArray(allowedKeys) && !(allowedKeys instanceof Set))) return null;
		const allowed = new Set(allowedKeys);
		if (!allowed.has(key)) return null;
		const record = records.find(item => (item.key || item.target) === key);
		if (!record) return null;
		return Object.freeze({
			key,
			target: record.target,
			authority: record.authority,
			scope: record.scope,
			gate: record.gate,
			persistence: record.persistence,
		});
	}

	globalThis.OpenFieldSettingsAuthority = Object.freeze({ resolve, keys });
})();
