"use strict";
const el = id => document.getElementById(id);
const LOCALE_KEY = "openfield.locale";
const STRINGS = {
  "zh-CN": {
    product: "开野远程", console: "服务器管理", langAuto: "跟随浏览器", remoteDesktop: "远程桌面 ↗",
    loginTitle: "登录或注册", email: "邮箱", next: "下一步", autoRegister: "新邮箱会自动注册。",
    codeTitle: "输入验证码", code: "6 位验证码", signIn: "登录", changeEmail: "更换邮箱",
    codeHint: "10 分钟内有效，60 秒后可重发。", sentTo: e => `已发送到 ${e}`,
    resend: "重新获取", resendIn: s => `重新获取（${s} 秒）`,
    overview: "服务器概览", refresh: "刷新", logout: "退出登录", leave: "退出当前账号",
    mailMissing: "还没有配置发信。用户收不到登录验证码，请先在下方填写 SMTP。",
    registration: "谁可以注册", regOpen: "任何邮箱", regInvite: "仅受邀邮箱", regDomain: "指定域名",
    domains: "允许的域名（逗号分隔，如 example.org）", save: "保存",
    codePolicy: p => `登录验证码 ${p.codeTtlSeconds / 60} 分钟有效；同一邮箱 ${p.resendIntervalSeconds} 秒一次，每小时最多 ${p.perEmailHourly} 次；连续 ${p.maxFailures} 次输错锁定 ${p.lockSeconds / 60} 分钟。`,
    mailSettings: "发信设置", smtpHost: "SMTP 服务器", smtpPort: "端口", smtpTLS: "加密", tlsNone: "不加密（仅本机中继）",
    smtpFrom: "发件人", smtpUser: "用户名", smtpPassword: "密码或授权码",
    smtpHint: "密码只写不读；留空表示保持不变。清空服务器地址并保存会改回使用环境变量。",
    sourceAdmin: "使用后台设置", sourceEnv: "使用环境变量", sourceNone: "未配置", sourceLog: "未配置（验证码写入服务器日志，仅测试用）",
    passwordSet: "已保存密码", testMail: "发送测试邮件", testSent: e => `测试邮件已发送到 ${e}`,
    devices: "设备", enroll: "签发设备注册令牌", accounts: "账号",
    footer: "仅显示连接统计和设备信息。注册令牌仅供一台新设备使用，请通过安全渠道交给设备所有者。",
    reauthTitle: "确认是你本人", reauthText: e => `验证码已发送到 ${e}，输入后继续。`, confirm: "确认", cancel: "取消",
    saved: "已保存", tokenText: t => `一次性令牌，10 分钟有效，60 秒后隐藏　${t}`,
    statVersion: "服务版本", statOnline: "在线设备", statViewers: "控制端连接", statStun: "内置 STUN", statHttps: "管理连接",
    on: "已开启", off: "未开启", localHttp: "本机 HTTP", online: "在线", offline: "离线", disabled: "已停用", normal: "正常",
    thDevice: "设备", thPlatform: "平台", thState: "状态", thViewers: "连接数", thAccount: "登录账号", thRole: "角色",
    empty: "暂无记录", notAdmin: "当前账号不是管理员。", officialService: "官方服务",
    errors: {
      invalid_email: "邮箱格式不正确。", registration_closed: "这台服务器不允许这个邮箱注册，请联系管理员邀请。",
      rate_limited: s => `操作太频繁，请 ${s} 秒后再试。`, mail_unavailable: "服务器暂时无法发送邮件，请联系管理员检查发信设置。",
      invalid_code: n => `验证码不正确，还可以再试 ${n} 次。`, code_expired: "验证码已过期，请重新获取。",
      locked: s => `输错次数过多，请 ${Math.ceil(s / 60)} 分钟后再试。`, account_disabled: "这个账号已被停用。",
      invalid_domain: "域名格式不正确。", invalid_smtp: "SMTP 设置不完整或格式不正确。", mail_delivery_failed: "测试邮件发送失败：",
      generic: "操作失败，请检查网络或权限后重试。", tls: "远程访问必须使用 HTTPS。",
    },
  },
  en: {
    product: "OpenFieldRemote", console: "Server admin", langAuto: "Follow browser", remoteDesktop: "Remote desktop ↗",
    loginTitle: "Sign in or sign up", email: "Email", next: "Next", autoRegister: "New emails are registered automatically.",
    codeTitle: "Enter the code", code: "6-digit code", signIn: "Sign in", changeEmail: "Use another email",
    codeHint: "Valid for 10 minutes. You can resend after 60 seconds.", sentTo: e => `Sent to ${e}`,
    resend: "Resend code", resendIn: s => `Resend (${s}s)`,
    overview: "Server overview", refresh: "Refresh", logout: "Sign out", leave: "Sign out of this account",
    mailMissing: "Mail is not configured. Users cannot receive sign-in codes until SMTP is set up below.",
    registration: "Who can sign up", regOpen: "Any email", regInvite: "Invited emails only", regDomain: "Specific domains",
    domains: "Allowed domains (comma separated, e.g. example.org)", save: "Save",
    codePolicy: p => `Sign-in codes last ${p.codeTtlSeconds / 60} minutes; one per ${p.resendIntervalSeconds}s and at most ${p.perEmailHourly} per hour per email; ${p.maxFailures} wrong codes lock the email for ${p.lockSeconds / 60} minutes.`,
    mailSettings: "Mail delivery", smtpHost: "SMTP server", smtpPort: "Port", smtpTLS: "Encryption", tlsNone: "None (local relay only)",
    smtpFrom: "From address", smtpUser: "Username", smtpPassword: "Password or app password",
    smtpHint: "The password is write-only; leave it empty to keep the current one. Clearing the server and saving falls back to environment variables.",
    sourceAdmin: "Using admin settings", sourceEnv: "Using environment variables", sourceNone: "Not configured", sourceLog: "Not configured (codes go to the server log, testing only)",
    passwordSet: "Password saved", testMail: "Send test mail", testSent: e => `Test mail sent to ${e}`,
    devices: "Devices", enroll: "Issue device enrollment token", accounts: "Accounts",
    footer: "Only connection statistics and device information are shown. An enrollment token works for one new device; hand it over through a secure channel.",
    reauthTitle: "Confirm it's you", reauthText: e => `We sent a code to ${e}. Enter it to continue.`, confirm: "Confirm", cancel: "Cancel",
    saved: "Saved", tokenText: t => `One-time token, valid for 10 minutes, hidden after 60 seconds:  ${t}`,
    statVersion: "Version", statOnline: "Devices online", statViewers: "Controller connections", statStun: "Built-in STUN", statHttps: "Admin connection",
    on: "On", off: "Off", localHttp: "Local HTTP", online: "Online", offline: "Offline", disabled: "Disabled", normal: "Active",
    thDevice: "Device", thPlatform: "Platform", thState: "Status", thViewers: "Connections", thAccount: "Account", thRole: "Role",
    empty: "Nothing yet", notAdmin: "This account is not an administrator.", officialService: "Official service",
    errors: {
      invalid_email: "That email address doesn't look right.", registration_closed: "This server doesn't allow this email to sign up. Ask an administrator for an invitation.",
      rate_limited: s => `Too many attempts. Try again in ${s} seconds.`, mail_unavailable: "The server can't send mail right now. Ask the administrator to check mail settings.",
      invalid_code: n => `Wrong code. ${n} attempts left.`, code_expired: "The code has expired. Request a new one.",
      locked: s => `Too many wrong codes. Try again in ${Math.ceil(s / 60)} minutes.`, account_disabled: "This account has been disabled.",
      invalid_domain: "A domain is not valid.", invalid_smtp: "SMTP settings are incomplete or invalid.", mail_delivery_failed: "Test mail failed: ",
      generic: "Something went wrong. Check the connection or your permissions and try again.", tls: "Remote access requires HTTPS.",
    },
  },
};
let locale = "zh-CN", context = "", principal = null, pendingEmail = "", countdown = 0, countdownTimer, secretTimer, settings = null;

function resolveLocale(choice) {
  if (choice === "zh-CN" || choice === "en") return choice;
  const languages = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || ""];
  return /^zh\b/i.test(languages[0] || "") ? "zh-CN" : "en";
}
function t(key, ...args) {
  const value = STRINGS[locale][key];
  return typeof value === "function" ? value(...args) : value;
}
function applyLocale() {
  let choice = "auto";
  try { choice = localStorage.getItem(LOCALE_KEY) || "auto"; } catch {}
  el("language").value = ["auto", "zh-CN", "en"].includes(choice) ? choice : "auto";
  locale = resolveLocale(choice);
  document.documentElement.lang = locale === "en" ? "en" : "zh-CN";
  document.title = `${t("product")} · ${t("console")}`;
  document.querySelectorAll("[data-i18n]").forEach(node => {
    const value = STRINGS[locale][node.dataset.i18n];
    if (typeof value === "string") node.textContent = value;
  });
  renderResend();
  if (pendingEmail) el("code-sent-to").textContent = t("sentTo", pendingEmail);
  if (settings) renderSettings(settings);
}
function errorText(payload, status) {
  const errors = STRINGS[locale].errors;
  const code = payload && payload.error;
  if (status === 426) return errors.tls;
  if (code === "rate_limited") return errors.rate_limited(payload.retryAfter || 60);
  if (code === "invalid_code") return errors.invalid_code(payload.attemptsLeft ?? 0);
  if (code === "locked") return errors.locked(payload.retryAfter || 900);
  if (code === "mail_delivery_failed") return errors.mail_delivery_failed + (payload.detail || "");
  return (typeof errors[code] === "string" && errors[code]) || errors.generic;
}
class APIError extends Error {
  constructor(status, payload) { super(String(status)); this.status = status; this.payload = payload; }
}
async function api(path, body, method) {
  const headers = { "Accept": "application/json" };
  if (context && path!=="config" && path!=="admin/setup") headers["X-OpenField-Account-Context"] = context;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch("/api/v1/" + path, {
    method: method || (body !== undefined ? "POST" : "GET"), headers,
    body: body !== undefined ? JSON.stringify(body) : undefined, cache: "no-store", redirect: "error", credentials: "same-origin",
  });
  const payload = response.status === 204 ? {} : await response.json().catch(() => null);
  if (!response.ok) throw new APIError(response.status, payload);
  return payload || {};
}
// withReauth retries an operation once after an email step-up when the
// server asks for recent authentication.
async function withReauth(operation) {
  try { return await operation(); }
  catch (error) {
    if (!(error instanceof APIError) || error.status !== 428) throw error;
    await reauthenticate();
    return await operation();
  }
}
async function reauthenticate() {
  await api("auth/reauth/email-code", { locale });
  el("reauth-text").textContent = t("reauthText", principal ? principal.username : "");
  el("reauth-code").value = "";
  const confirmed = await new Promise(resolve => {
    el("reauth").returnValue = "";
    el("reauth").onclose = () => resolve(el("reauth").returnValue === "confirm");
    el("reauth").showModal();
    el("reauth-code").focus();
  });
  if (!confirmed) throw new APIError(0, { error: "cancelled" });
  await api("auth/reauth/email", { code: el("reauth-code").value.trim() });
}
function forgetSecret() {
  clearTimeout(secretTimer);
  el("secret").textContent = "";
  el("secret").hidden = true;
}
function show(view) {
  for (const id of ["login-email", "login-code", "panel", "setup"]) el(id).hidden = id !== view;
  el("leave").hidden = true;
}
function lock() {
  forgetSecret();
  el("content").replaceChildren();
  hideConsole();
  context = ""; principal = null; settings = null;
  show(pendingEmail ? "login-code" : "login-email");
}
function renderResend() {
  const button = el("resend");
  button.disabled = countdown > 0;
  button.textContent = countdown > 0 ? t("resendIn", countdown) : t("resend");
}
function startCountdown(seconds) {
  clearInterval(countdownTimer);
  countdown = seconds;
  renderResend();
  countdownTimer = setInterval(() => {
    countdown = Math.max(0, countdown - 1);
    renderResend();
    if (!countdown) clearInterval(countdownTimer);
  }, 1000);
}
function renderSettings(value) {
  settings = value;
  const radio = document.querySelector(`input[name="registration"][value="${value.registration}"]`);
  if (radio) radio.checked = true;
  if (document.activeElement !== el("domains")) el("domains").value = (value.domains || []).join(", ");
  el("domains-field").hidden = value.registration !== "domain";
  el("code-policy").textContent = t("codePolicy", value);
  const smtp = value.smtp || {};
  el("smtp-host").value = smtp.host || "";
  el("smtp-port").value = smtp.port || "";
  el("smtp-tls").value = smtp.tls || "tls";
  el("smtp-from").value = smtp.from || "";
  el("smtp-username").value = smtp.username || "";
  el("smtp-password").value = "";
  el("smtp-password").placeholder = smtp.passwordSet ? t("passwordSet") : "";
  el("smtp-source").textContent = smtp.source === "admin" ? t("sourceAdmin") : smtp.source === "environment" ? t("sourceEnv") : (value.mailLog ? t("sourceLog") : t("sourceNone"));
  el("mail-warning").hidden = Boolean(value.mail);
}
async function sendCode() {
  const email = el("email").value.trim();
  const result = await api("auth/email-code", { email, locale });
  pendingEmail = email;
  el("code-sent-to").textContent = t("sentTo", email);
  el("code").value = "";
  startCountdown(result.resendAfter || 60);
  show("login-code");
  el("code").focus();
}
el("login-email").onsubmit = event => {
  event.preventDefault();
  perform(sendCode, () => {});
};
el("login-code").onsubmit = event => {
  event.preventDefault();
  perform(async () => {
    const code = el("code").value.trim();
    el("code").value = "";
    const result = await api("auth/email-login", { email: pendingEmail, code, clientName: "OpenFieldRemote Admin", browser: true, remember: true });
    if (!result.authenticated) throw new APIError(0, null);
    pendingEmail = "";
    rememberBrowser();
    location.reload();
  }, error => {
    if (error.payload && ["code_expired", "locked"].includes(error.payload.error)) el("code").value = "";
  });
};
el("code").addEventListener("input", () => {
  const value = el("code").value.replace(/\D/g, "").slice(0, 6);
  el("code").value = value;
  if (value.length === 6) el("login-code").requestSubmit();
});
el("resend").onclick = () => perform(async () => {
  el("email").value = pendingEmail;
  await sendCode();
}, () => {});
el("change-email").onclick = () => {
  pendingEmail = "";
  clearInterval(countdownTimer); countdown = 0;
  show("login-email");
  el("email").focus();
};
el("language").onchange = () => {
  try { localStorage.setItem(LOCALE_KEY, el("language").value); } catch {}
  applyLocale();
  if (principal || !el("setup").hidden) perform(refresh);
};
document.querySelectorAll('input[name="registration"]').forEach(radio => radio.addEventListener("change", () => {
  el("domains-field").hidden = radio.value !== "domain" || !radio.checked;
}));
el("registration-form").onsubmit = event => {
  event.preventDefault();
  const selected = document.querySelector('input[name="registration"]:checked');
  const domains = el("domains").value.split(/[,\s]+/).map(v => v.trim()).filter(Boolean);
  perform(async () => {
    await reauthenticate();
    const result = await api("admin/auth-settings", { registration: selected ? selected.value : "open", domains }, "PUT");
    await api("admin/time-limits", { assistMinutes: Number(el("assist").value), sessionHours: Number(el("session").value) });
    renderSettings(result);
    el("notice").textContent = t("saved");
  }, () => {});
};
el("smtp-form").onsubmit = event => {
  event.preventDefault();
  const smtp = {
    host: el("smtp-host").value.trim(), port: Number(el("smtp-port").value) || 0, tls: el("smtp-tls").value,
    from: el("smtp-from").value.trim(), username: el("smtp-username").value.trim(),
  };
  if (el("smtp-password").value) smtp.password = el("smtp-password").value;
  perform(async () => {
    const result = await withReauth(() => api("admin/auth-settings", { smtp }, "PUT"));
    renderSettings(result);
    el("notice").textContent = t("saved");
  }, () => {});
};
el("smtp-tls").onchange = () => {
  if (!el("smtp-port").value || ["465", "587"].includes(el("smtp-port").value)) {
    el("smtp-port").value = el("smtp-tls").value === "tls" ? "465" : el("smtp-tls").value === "starttls" ? "587" : el("smtp-port").value;
  }
};
el("test-mail").onclick = () => perform(async () => {
  const result = await api("admin/test-mail", { locale });
  el("notice").textContent = t("testSent", result.to);
}, () => {});
el("refresh").onclick = () => perform(refresh);
el("logout").onclick = el("leave").onclick = () => perform(async () => { await api("auth/forget", {browser:true}); await api("auth/logout", {}); rememberBrowser(false); hideConsole(); location.reload(); });
el("enroll").onclick = () => perform(async () => {
  forgetSecret();
  const { token } = await withReauth(() => api("enrollment-tokens?purpose=external", {}));
  el("secret").textContent = t("tokenText", token);
  el("secret").hidden = false;
  secretTimer = setTimeout(forgetSecret, 60000);
}, () => {});

const l = (zh,en) => locale === "zh-CN" ? zh : en;
const view = el("content");
const route = location.pathname.replace(/^\/admin\/?/,"").replace(/\/$/,"").split("/");
const page = route[0], target = decodeURIComponent(route[1] || "");
let polling, generation = 0;
const pages = () => [
  ["",l("概览","Overview"),"03"],["members",l("成员","Members"),"04"],["devices",t("devices"),"07"],
  ["sessions",l("活动会话","Sessions"),"09"],["logs",l("连接日志","Logs"),"10"],
  ["network",l("网络与中转","Network"),"11"],["security",l("安全策略","Security"),"12"],
  ["clients",l("客户端接入","Clients"),"13"],["maintenance",l("备份与升级","Maintenance"),"14"],
  ["about",l("关于","About"),"15"]
];
function node(tag, cls="", ...children) {
  const n = document.createElement(tag);
  n.className = cls;
  n.append(...children.filter(v => v != null));
  return n;
}
const row = (...items) => node("div","row",...items);
const grid = (...items) => node("div","grid",...items);
const muted = text => node("p","muted",text);
const badge = (text, variant="") => node("span","badge "+variant,text);
const card = (heading,...items) => node("article","",heading ? node("h2","",heading) : null,...items);
const link = (text,href,cls="") => Object.assign(node("a",cls,text),{href});
const action = (text,fn,cls="light") => Object.assign(node("button",cls,text),{type:"button",onclick:()=>perform(fn)});
const input = (props={}) => Object.assign(node("input"),props);
const label = (text,control) => node("label","",text,control);
const submit = text => node("button","primary",text);
const encode = encodeURIComponent;
const display = d => d.alias || d.name;
const platform = d => d.platform==="darwin" ? "macOS" : d.platform;
const when = time => time ? new Date(time).toLocaleString(locale,{dateStyle:"medium",timeStyle:"short"}) : "—";
const duration = seconds => {
  const minutes = Math.max(0,Math.floor(seconds/60));
  if(minutes>=1440) return Math.floor(minutes/1440)+l(" 天 ","d ")+Math.floor(minutes/60%24)+l(" 小时","h");
  return [Math.floor(minutes/60),minutes%60,Math.floor(Math.max(0,seconds)%60)].map(n=>String(n).padStart(2,"0")).join(":");
};
const copy = value => action(l("复制","Copy"),async()=>{await navigator.clipboard.writeText(value);notice(l("已复制","Copied"))});
const originLink = path => "/admin/"+path;
const memberLink = u => link(u.displayName,originLink("members/"+encode(u.id)));
const deviceLink = d => link(display(d),originLink("devices/"+encode(d.id)));
const notice = message => {el("notice").textContent=message};
const options = items => {
  const select = node("select");
  for (const [id,title] of items) select.add(new Option(title,id));
  return select;
};
function form(fn,...children) {
  const f = node("form","",...children);
  f.onsubmit = event => {event.preventDefault();perform(fn)};
  return f;
}
function listing(headings, rows) {
  if(!rows.length) return node("div","empty",t("empty"));
  const table = node("table","",node("thead","",node("tr","",...headings.map(h=>node("th","",h)))));
  const body = node("tbody");
  for (const cells of rows) {
    const tr = node("tr");
    cells.forEach((item,i)=>{
      const td = node("td","",node("div","cell",item));
      td.dataset.label = headings[i];
      tr.append(td);
    });
    const destination = tr.querySelector("a");
    if(destination) {
      tr.classList.add("clickable");
      tr.onclick = e => {if(!e.target.closest("a,button")) location.assign(destination.href)};
    }
    body.append(tr);
  }
  table.append(body);
  return table;
}
function confirmAction(title,detail,requiredName="") {
  const dialog = el("decision");
  const typed = input({autocomplete:"off"});
  const confirm = node("button","danger",t("confirm"));
  if(requiredName){
    confirm.disabled=true;
    typed.oninput=()=>{confirm.disabled=typed.value!==requiredName};
  }
  const body = node("form","",node("h2","",title),muted(detail),
    requiredName ? label(l("输入设备名确认","Type the device name to confirm"),typed):null,
    row(Object.assign(node("button","light",t("cancel")),{type:"button",onclick:()=>dialog.close()}),confirm));
  body.onsubmit=e=>{e.preventDefault();if(!requiredName || typed.value===requiredName)dialog.close("yes")};
  dialog.replaceChildren(body);
  dialog.returnValue="";
  return new Promise(resolve=>{
    dialog.onclose=()=>resolve(dialog.returnValue==="yes");
    dialog.showModal();
  });
}
async function perform(fn,onError) {
  notice("");
  const source=document.activeElement;
  const busy=source?.matches("button")&&!source.disabled;
  if(busy)source.disabled=true;
  try{await fn()}
  catch(err){
    if(err.payload?.error==="cancelled")return;
    if((err.status===401 && !onError && err.payload?.error!=="invalid_code")||err.payload?.code==="account_context_changed"){
      await refresh().catch(()=>notice(STRINGS[locale].errors.generic));return;
    }
    const message = {
      invalid_limits:l("检查限速范围，画面与总带宽至少 0.064 Mbps，文件至少 1 KiB/s，或填 0 不限。","Use at least 0.064 Mbps and 1 KiB/s, or 0 for unlimited."),
      invalid_setup:l("初始化码不正确，请检查服务器本次启动日志。","Check the setup code in the latest startup log."),
      invalid_instance:l("检查名称及 HTTPS 地址。","Check the instance name and HTTPS origin."),
      invite_conflict:l("邮箱已使用或已有待接受邀请。","This address is already registered or invited."),
      invalid_backup:l("口令或备份文件无效。","The password or backup is invalid."),
      backup_failed:l("无法生成备份，请检查数据目录权限和可用空间。","Backup failed. Check storage and permissions."),
      email_taken:l("邮箱已被使用。","That email is already in use."),
      account_has_devices:l("这个账号下还有设备，不能替他更换邮箱。","This account still has devices, so you cannot change its email."),
      not_device_owner:l("只有添加设备的账号才能共享它。","Only the account that added a device can share it."),
      session_gone:l("会话已结束。","This session has ended.")
    };
    notice(message[err.payload?.error] || errorText(err.payload,err.status));
    if(onError)onError(err);
  } finally {
    if(busy)source.disabled=false;
    renderResend();
  }
}
function rememberBrowser(signedIn=true){
  try{
    if(signedIn)localStorage.setItem("openfield.web.directory","{}");
    else localStorage.removeItem("openfield.web.directory");
  }catch{}
}
function hideConsole() {
  clearInterval(polling);
  el("nav").hidden=el("logout").hidden=true;
  document.body.classList.remove("managed");
  delete document.body.dataset.screen;
  try{sessionStorage.removeItem("openfield.admin.counters")}catch{}
}
function scrollToPage(){
  const current = el("nav").querySelector("[aria-current]");
  if(current && el("nav").scrollWidth>el("nav").clientWidth) {
    el("nav").scrollLeft = current.offsetLeft - (el("nav").clientWidth - current.offsetWidth)/2;
  }
}
window.addEventListener("resize",scrollToPage);
function shell() {
  const routes=pages();
  const [,title,screen]=routes.find(([key])=>key===page)||routes[0];
  el("nav").replaceChildren(...routes.map(([key,text])=>{
    const entry=link(text,originLink(key));
    if(key===page) entry.setAttribute("aria-current","page");
    return entry;
  }));
  el("nav").hidden=el("logout").hidden=false;
  document.body.classList.add("managed");
  scrollToPage();
  document.title=title+" · "+t("console");
  el("heading").textContent=title;
  show("panel");
  return screen;
}
async function refresh() {
  const current=++generation;
  clearInterval(polling);
  forgetSecret();
  const [setupState,initial]=await Promise.all([api("admin/setup"),api("config")]);
  if(current!==generation)return;
  let config=initial;
  if(setupState.required){
    hideConsole();show("setup");setup(config.instance?.name);
    document.body.dataset.screen="S01";
    return;
  }
  if(!config.authenticated){
    context="";
    if(window.isSecureContext) {
      try{
        const resume=async()=>{
          // Another user or admin tab may have rotated the same cookie.
          if(navigator.locks && (config=await api("config")).authenticated)return;
          await api("auth/resume",{browser:true,clientName:"OpenFieldRemote Admin"});
          config=await api("config");
          if(!config.authenticated)throw new Error("Session unavailable");
        };
        if(navigator.locks)await navigator.locks.request("openfield-web-resume",resume);
        else await resume();
      }catch(err){if(err.status!==401 || err.payload?.error!=="resume_invalid")throw err}
    }
  }
  if(current!==generation)return;
  if(!config.authenticated){
    lock();
    document.querySelector('[data-i18n="autoRegister"]').hidden=config.emailLogin?.registration!=="open";
    el("instance-line").textContent=(config.instance?.name || "")+" · "+location.origin;
    el("send-code").disabled=!window.isSecureContext;
    if(!window.isSecureContext)notice(STRINGS[locale].errors.tls);
    return;
  }
  if(!config.accountContext || !["admin","owner"].includes(config.principal?.role)){
    lock();show(null);el("leave").hidden=false;notice(t("notAdmin"));return;
  }
  if(page==="setup"&&!target){location.replace("/admin/");return}
  context=config.accountContext;
  principal=config.principal;
  pendingEmail="";
  let screen=shell();
  el("security").hidden=el("enrollment").hidden=true;
  view.replaceChildren();
  if(page==="setup"&&target==="check"){
    screen="02";el("heading").textContent=l("服务器已就绪，检查一下网络","Server ready · Network checks");
    const system=await api("admin/system");
    view.append(diagnostics(system),row(link(l("稍后处理","Review later"),"/admin/"),link(l("进入后台","Open console"),"/admin/","button")));
  }else if(page==="members"){
    if(target==="invite"){screen="05";await invite()}
    else if(target){screen="06";await member()}
    else await members();
  }else if(page==="devices"){
    if(target){screen="08";await device()}else await devices();
  }else if(page==="sessions")await sessions();
  else if(page==="logs")await logs();
  else if(page==="network")await network();
  else if(page==="security")await security();
  else if(page==="clients")await clients();
  else if(page==="maintenance")await maintenance();
  else if(page==="about")await about();
  else await dashboard();
  if(current===generation)document.body.dataset.screen="S"+screen;
}
function setup(instanceName) {
  const code=input({type:"password",autocomplete:"off",required:true,id:"setup-code",maxLength:128});
  const name=input({value:instanceName||t("product"),required:true,maxLength:80,id:"setup-name"});
  const origin=input({type:"url",value:location.origin,required:true,id:"setup-origin"});
  const email=input({type:"email",required:true,id:"setup-email",placeholder:"admin@example.org"});
  const host=input({placeholder:"smtp.example.org"}), port=input({type:"number",min:1,max:65535,value:465});
  const mode=options([["tls","SSL/TLS"],["starttls","STARTTLS"],["none",t("tlsNone")]]);
  mode.onchange=()=>port.value=mode.value==="tls"?465:587;
  const from=input({type:"email",placeholder:"no-reply@example.org"});
  const username=input({autocomplete:"off"}),password=input({type:"password",autocomplete:"new-password"});
  const otp=input({id:"setup-otp",inputMode:"numeric",pattern:"[0-9]{6}",maxLength:6,autocomplete:"one-time-code",required:true});
  const send=action(l("发送验证码","Send code"),async()=>{
    if(!email.reportValidity() || !code.reportValidity() || !name.reportValidity() || !origin.reportValidity())return;
    await api("admin/setup",{setupCode:code.value,email:email.value,origin:origin.value,name:name.value,locale,
      smtp:host.disabled?undefined:{host:host.value,port:Number(port.value),username:username.value,password:password.value,from:from.value,tls:mode.value}});
    notice(t("sentTo",email.value));
    password.value="";
    for(const field of [name,origin,host,port,mode,from,username,password])field.disabled=true;
    otp.focus();
  });
  const panel=form(async()=>{
    await api("admin/setup",{setupCode:code.value,email:email.value,code:otp.value});
    rememberBrowser();
    location.replace("/admin/setup/check");
  },node("h1","",l("设置你的开野远程服务器","Set up your server")),
  muted(l("初始化码在本次启动日志中。首个验证成功的邮箱将成为所有者。","Use the code from the current startup log. The first verified address becomes the owner.")),
  label(l("初始化码","Setup code"),code),
  grid(label(l("服务器名称","Instance name"),name),label(l("服务器地址","Server origin"),origin)),
  node("h2","",t("mailSettings")),muted(l("登录需要 SMTP。已在服务器配置时可留空。","SMTP is required for sign-in. Leave blank if already configured.")),
  grid(label(t("smtpHost"),host),label(t("smtpPort"),port),label(t("smtpTLS"),mode),label(t("smtpFrom"),from),label(t("smtpUser"),username),label(t("smtpPassword"),password)),
  grid(label(l("管理员邮箱","Owner email"),email),label(t("code"),otp)),
  row(send,submit(l("创建并进入后台","Create and open console"))));
  el("setup").replaceChildren(card("",panel));
  if(!window.isSecureContext){for(const e of panel.elements)e.disabled=true;notice(STRINGS[locale].errors.tls)}
}
// A result applies to this browser and endpoint only. Until a retest
// succeeds keep failed checks visible when leaving setup for the overview.
function networkFinding(key, endpoint, ok) {
  try{
    const name="openfield.admin.failed."+key;
    if(ok===undefined)return !!endpoint && sessionStorage.getItem(name)===endpoint;
    if(ok)sessionStorage.removeItem(name);
    else sessionStorage.setItem(name,endpoint);
  }catch{}
  return false;
}
// Test the WebSocket upgrade through the browser's actual reverse proxy.
// Close after the public challenge, before sending any viewer credentials.
function relayCheck(){
  const result=badge(l("检查中","Testing"));
  const ws=new WebSocket((location.protocol==="https:"?"wss://":"ws://")+location.host+"/ws/viewer");
  const timeout=setTimeout(()=>done(false),5000);
  function done(ok){
    clearTimeout(timeout);
    networkFinding("relay",location.host,ok);
    result.textContent=location.host+" · "+(ok?l("握手成功","Handshake OK"):l("握手失败","Handshake failed"));
    result.className="badge "+(ok?"ok":"warn");
    ws.onerror=ws.onclose=ws.onmessage=null;
    ws.close();
  }
  ws.onmessage=e=>{
    try{done(JSON.parse(e.data).type==="viewer_challenge")}catch{done(false)}
  };
  ws.onerror=ws.onclose=()=>done(false);
  return result;
}
function diagnostics(info){
  const seconds=Math.round((Date.now()-info.time)/1000);
  const test=badge(info.stun?l("检查中","Testing"):t("off"),"warn");
  const port=info.stun?.split(":").pop() || 3478;
  const details=node("details","",node("summary","",l("查看做法","How to fix")),
    muted(l("设置 OPENFIELD_STUN_LISTEN 与 OPENFIELD_STUN_PUBLIC，重启服务器。放行防火墙及路由器入站 UDP 端口，再从外网检查。","Set OPENFIELD_STUN_LISTEN and OPENFIELD_STUN_PUBLIC, restart, allow inbound UDP on the firewall and router, then test from an outside network.")),
    node("code","", "sudo ufw allow "+port+"/udp"));
  if(info.stun) checkSTUN(info.stun,test);
  const tlsText=info.expires?when(info.expires)+(info.selfSigned?l(" · 自签名"," · self-signed"):""):info.https?l("HTTPS 代理","HTTPS proxy"):t("localHttp");
  return card(l("网络自检","Network checks"),
    action(l("重新检查","Check again"),refresh),
    pair(l("HTTPS 证书","HTTPS certificate"),badge(tlsText,info.https&&!info.selfSigned&&(!info.expires||Date.parse(info.expires)>Date.now())?"ok":"warn")),
    pair("STUN · UDP "+port,test),details,
    pair(l("加密中转","Encrypted relay"),relayCheck()),
    pair(l("邮件发送","Mail delivery"),info.logOnly?t("sourceLog"):info.mail?l("SMTP 已配置","SMTP configured"):t("sourceNone")),
    pair(l("时间偏差（相对浏览器）","Clock difference to browser"),badge(seconds+" s"+(Math.abs(seconds)>10?" · NTP":""),Math.abs(seconds)>10?"warn":"ok")));
}
async function checkSTUN(address,label){
  let pc,timeout;
  const done=(text,ok=false)=>{
    clearTimeout(timeout);
    networkFinding("stun",address,ok);
    label.textContent=text;
    label.className="badge "+(ok?"ok":"warn");
    if(pc){pc.onicecandidate=null;pc.close()}
  };
  try{
    pc=new RTCPeerConnection({iceServers:[{urls:"stun:"+address}]});
    timeout=setTimeout(()=>done(l("此浏览器未检测到公网候选地址","No public candidate from this browser")),5000);
    pc.onicecandidate=e=>{if(e.candidate?.type==="srflx")done(l("此浏览器可达","Reachable here"),true)};
    pc.createDataChannel("probe");
    await pc.setLocalDescription(await pc.createOffer());
  }catch{done(l("浏览器无法检测","Browser check unavailable"))}
}
const pair=(term,value)=>node("div","pair",node("span","muted",term),node("div","",value));
const percent=(part,total)=>total ? Math.round(100*part/total)+"%" : "—";
const routeReasons=[
  ["connect_failed","没有打通","No direct path found"],["path_lost","直连中断","Direct path lost"],
  ["stalled","直连画面停住","Direct picture stalled"],["slow_direct","直连太慢","Direct path too slow"],
  ["network_changed","网络变化","Network changed"],["relay_only","改为只用中转","Switched to relay only"]
];
function counters(stats){
  return node("div","stats",...[
    [t("statOnline"),stats.online+" / "+stats.total,"devices"],[l("活动会话","Active sessions"),stats.active,"sessions"],
    [l("今日连接 · UTC","Today · UTC"),stats.today,"logs"],[l("直连成功率 · 7 天","Direct success · 7 days"),stats.direct,"network"]
  ].map(([name,value,path])=>link(node("div","",name,node("strong","",value)),originLink(path))));
}
async function dashboard(){
  const [info,directory,active,pending,limits]=await Promise.all(["admin/system","admin/devices","admin/sessions","team/invitations","admin/relay-limits"].map(path=>api(path)));
  const list=directory.devices.filter(d=>d.status!=="revoked");
  const stats={total:list.length,online:list.filter(d=>d.online).length,active:active.sessions.length,today:info.summary.today,direct:percent(info.summary.direct,info.summary.sessions)};
  try{sessionStorage.setItem("openfield.admin.counters",JSON.stringify(stats))}catch{}
  const issues=[];
  if(!info.mail || info.logOnly)issues.push([t(info.logOnly?"sourceLog":"sourceNone")+" · SMTP","security"]);
  if(networkFinding("relay",location.host))issues.push([l("此浏览器上次中转握手失败","Relay handshake failed in this browser"),"network"]);
  if(!info.https || info.selfSigned || (info.expires && Date.parse(info.expires)-Date.now()<30*86400000))issues.push([l("核对 HTTPS 证书","Review HTTPS certificate"),"setup/check"]);
  if(!info.stun)issues.push([l("STUN 未开启","STUN is off"),"network"]);
  else if(networkFinding("stun",info.stun))issues.push([l("此浏览器上次 STUN 检查未通过","STUN check failed in this browser"),"network"]);
  if(Math.abs(info.time-Date.now())>10000)issues.push([l("检查时间同步","Check clock sync"),"setup/check"]);
  const invitations=pending.invitations.filter(i=>!i.consumedAt&&!i.revokedAt).length;
  if(invitations)issues.push([invitations+l(" 个邀请未接受"," invitations pending"),"members/invite"]);
  if(info.availableVersion&&info.availableVersion!==info.version)issues.push([l("可升级至 ","Upgrade to ")+info.availableVersion,"maintenance"]);
  const hour=Math.floor(info.time/3600000);
  const points=Array.from({length:24},(_,i)=>info.bandwidth.find(b=>b.hour===hour+i-23)?.peak||0);
  const peak=Math.max(...points);
  const chart=node("div","chart");
  points.forEach((point,i)=>{
    const bar=node("div","bar");
    bar.title=new Date((hour+i-23)*3600000).getHours()+":00 · "+(point/1e6).toFixed(2)+" Mbps";
    const height=Math.ceil(100*point/(peak||1));
    bar.style.height=Math.max(height,3)+"%";
    if(!height)bar.classList.add("zero");
    chart.append(bar);
  });
  view.append(counters(stats),card(l("中转带宽 · 24 小时","Relay bandwidth · 24h"),
    muted(l("峰值 ","Peak ")+(peak/1e6).toFixed(2)+" Mbps · "+l("上限 ","Limit ")+(limits.totalBitsPerSecond?limits.totalBitsPerSecond/1e6+" Mbps":l("不限","Unlimited"))),chart,
    node("div","axis",l("24 小时前","24h ago"),node("span","",l("现在","Now")))),
    card(l("需要处理","Needs attention"),...(issues.length?issues.map(([text,path])=>pair(text,link(l("查看 →","Review →"),originLink(path)))):[badge(l("暂无待办","All clear"),"ok")])),
    muted("v"+info.version+"   ·   "+l("已运行 ","Uptime ")+duration((info.time-Date.parse(info.started))/1000)+"   ·   "+l("最近备份 ","Last backup ")+when(info.lastBackup)));
}


function roles(owner) {
  const list=["admin","member","auditor"].map(x=>[x,x]);
  if(owner)list.unshift(["owner","owner"]);
  return list;
}
const inviteLabel = () => l("邀请成员","Invite member");
function filters(controls,headings,rows) {
  const result=node("div");
  const draw=()=>result.replaceChildren(listing(headings,rows()));
  controls.forEach(c=>c.oninput=draw);
  draw();
  return card("",node("div","filters",...controls),result);
}
const indexByID = items => new Map(items.map(item=>[item.id,item]));
const peopleFilter=users=>options([["",l("全部成员","All members")],...users.map(u=>[u.id,u.displayName+" · "+u.username])]);
const lookup=(needle,...values)=>values.join(" ").toLowerCase().includes(needle.trim().toLowerCase());
async function members() {
  const [{users},{invitations},{directory}]=await Promise.all(["team/users","team/invitations","admin/directory"].map(p=>api(p)));
  const invited=new Set(invitations.map(i=>i.acceptedUserId));
  const search=input({type:"search",placeholder:l("姓名或邮箱","Name or email")});
  const role=options([["",l("全部角色","All roles")],...roles(true)]);
  const status=options([["",l("全部状态","All statuses")],["false",t("normal")],["true",t("disabled")]]);
  view.append(row(link("＋ "+inviteLabel(),originLink("members/invite"),"button"),muted(users.length+l(" 名成员"," members"))),
    filters([search,role,status],[l("姓名","Name"),t("email"),t("thRole"),l("加入方式","Joined via"),t("thState"),l("最近登录","Last login")],()=>
      users.filter(u=>lookup(search.value,u.username,u.displayName)&&(!role.value||role.value===u.role)&&(!status.value||status.value===String(u.disabled)))
      .map(u=>[memberLink(u),u.username,u.role,u.role==="owner"?l("初始化","Setup"):invited.has(u.id)?l("受邀","Invitation"):badge(l("自行注册","Self sign-up"),"warn"),
      badge(u.disabled?t("disabled"):t("normal"),u.disabled?"warn":"ok"),when(directory.lastLogin[u.id]*1000)])));
}
async function invite() {
  el("heading").textContent=inviteLabel();
  const email=input({type:"email",autocomplete:"off",required:true,placeholder:"name@example.org"});
  const role=options([["member","member"],["admin","admin"]]);
  const help=muted("");
  role.onchange=()=>{help.textContent=role.value==="member"?
    l("成员可使用自己的设备、协助别人。","Members can use their devices and assist others."):
    l("管理员还可管理成员、设备和服务器设置。","Administrators can also manage members, devices and server settings.")};
  role.onchange();
  const generated=node("div");
  const pending=node("div");
  async function reloadInvites(){
    const {invitations}=await api("team/invitations");
    pending.replaceChildren(listing([t("email"),t("thRole"),l("有效期至","Expires"),""],invitations.filter(i=>!i.revokedAt&&!i.consumedAt)
    .map(i=>[i.username,i.role,Date.parse(i.expiresAt)>Date.now()?when(i.expiresAt):badge(l("已过期","Expired"),"warn"),
      action(l("作废","Revoke"),async()=>{
        if(!await confirmAction(l("作废邀请？","Revoke invitation?"),i.username))return;
        await withReauth(()=>api("team/invitations/"+encode(i.id)+"/revoke",{}));
        generated.replaceChildren();
        await reloadInvites();
      },"danger")])));
  }
  await reloadInvites();
  view.append(link("‹ "+l("成员","Members"),originLink("members")),card("",form(async()=>{
    const result=await withReauth(()=>api("admin/invite",{email:email.value,role:role.value,locale}));
    generated.replaceChildren(pair(l("7 天内有效，仅一次","Valid once for 7 days"),row(node("code","",result.url),copy(result.url))));
    email.value="";
    await reloadInvites();
  },grid(label(t("email"),email),label(t("thRole"),role)),help,
    muted(l("邀请邮件将同时发出。成员使用受邀邮箱接收验证码并登录即可加入。","An invitation will be emailed. Members join by signing in with that address.")),
    submit(l("生成邀请链接","Create invitation link"))),generated),card(l("未接受的邀请","Pending invitations"),pending));
}
async function member(){
  const [{users},{devices},{directory,sessionCount}]=await Promise.all(["team/users","admin/devices","admin/directory?member="+encode(target)].map(p=>api(p)));
  const u=users.find(i=>i.id===target);
  view.append(link("‹ "+l("成员","Members"),originLink("members")));
  if(!u){view.append(muted(t("empty")));return}
  el("heading").textContent=u.displayName;
  const allowed=u.id!==principal.userId&&u.role!=="owner"&&(u.role!=="admin"||principal.role==="owner");
  const role=options(roles(false));role.value=u.role;
  const mutate=async(nextRole,disabled)=>{
    await withReauth(()=>api("team/users/"+encode(u.id),{
      displayName:u.displayName,role:nextRole,disabled,expectedRole:u.role,
      expectedDisplayName:u.displayName,expectedDisabled:u.disabled,expectedSecurityResetRequired:u.securityResetRequired
    }));
    await refresh();
  };
  const roleBox=allowed?row(role,action(t("save"),async()=>{
    if(role.value===u.role)return;
    await reauthenticate();
    await mutate(role.value,u.disabled);
  })):badge(u.role);
  const accounts=card(l("账号与安全","Account and security"),
    pair(t("email"),u.username),pair(l("加入时间","Joined"),when(u.createdAt)),pair(t("thRole"),roleBox),
    pair(l("登录设备","Signed-in devices"),row(sessionCount,allowed?action(l("全部退出","Sign out all"),async()=>{
      if(!await confirmAction(l("退出所有登录？","Sign out everywhere?"),u.username))return;
      await withReauth(()=>api("admin/sign-out",{userId:u.id}));
      await refresh();
    }):null)));
  if(allowed&&!u.disabled) {
    const email=input({required:true,type:"email"});
    const code=input({inputMode:"numeric",autocomplete:"one-time-code",pattern:"[0-9]{6}",required:true,maxLength:6});
    accounts.append(node("details","",node("summary","",l("更换邮箱","Change email")),
     muted(l("由成员本人在新邮箱收取验证码，验证后才会生效。","The member must confirm the new address with a code.")),
     form(async()=>{
       await withReauth(()=>api("account/email",{userId:u.id,email:email.value,code:code.value}));
       await refresh();
     },grid(label(l("新邮箱","New email"),email),label(t("code"),code)),
     row(action(l("发送验证码","Send code"),async()=>{
       if(!email.reportValidity())return;
       await withReauth(()=>api("account/email-code",{userId:u.id,email:email.value,locale}));
       notice(t("sentTo",email.value));
     }),submit(t("confirm"))))));
  }
  const owned=devices.filter(d=>d.status!=="revoked"&&directory.owners[d.id]===u.id);
  view.append(accounts,card(l("名下设备","Owned devices"),...(owned.length?owned.map(d=>pair(deviceLink(d),d.online?t("online"):t("offline"))):[muted(t("empty"))])));
  if(allowed){
    const title=u.disabled?l("重新启用","Re-enable"):l("停用账号","Disable account");
    const detail=u.disabled?l("允许成员重新登录。","Allow this member to sign in again."):l("将退出所有登录并断开由该成员发起的会话。名下设备和文件会保留，可稍后重新启用账号。","All logins and sessions started by this member will end. Devices and files will be kept. You can re-enable the account later.");
    view.append(card(title,muted(detail),action(title,async()=>{
      if(await confirmAction(title+" · "+u.displayName,detail))await mutate(u.role,!u.disabled);
    },u.disabled?"light":"danger")));
  }
}
function appVersion(d,version,incompatibleVersions){
  const v=d.version;
  if(!v)return "—";
  if(incompatibleVersions.includes(v))return badge(v+" · "+l("协议不兼容，请升级","Incompatible protocol. Update the app."),"incompatible");
  const older=v.localeCompare(version,undefined,{numeric:true})<0;
  return older?badge(v+" · "+l("旧版，建议升级","Update recommended"),"warn"):v;
}
async function devices(){
  const [{devices},{users},{directory,version,incompatibleVersions}]=await Promise.all(["admin/devices","team/users","admin/directory"].map(p=>api(p)));
  const list=devices.filter(d=>d.status!=="revoked");
  const user=indexByID(users),online=list.filter(d=>d.online).length;
  const search=input({type:"search",placeholder:l("设备名或设备码","Name or device ID")});
  const status=options([["",l("全部 ","All ")+list.length],["true",t("online")+" "+online],["false",t("offline")+" "+(list.length-online)]]);
  const owner=peopleFilter(users);
  view.append(filters([search,status,owner],[t("thDevice"),l("归属","Owner"),t("thPlatform"),l("App 版本","App version"),l("最近活动","Last activity")],()=>
   list.filter(d=>lookup(search.value,d.id,d.name,d.alias)&&(!owner.value||directory.owners[d.id]===owner.value)&&(!status.value||status.value===String(d.online)))
    .map(d=>[row(deviceLink(d),d.viewers?badge(l("被控中","In use"),"warn"):null), user.get(directory.owners[d.id])?.displayName||"—",platform(d),appVersion(d,version,incompatibleVersions),d.online?badge(t("online"),"ok"):when(d.lastSeenAt)])));
}
async function device(){
  const [{devices},{users},{directory,version,incompatibleVersions},active]=await Promise.all(["admin/devices","team/users","admin/directory","admin/sessions"].map(p=>api(p)));
  const d=devices.find(item=>item.id===target&&item.status!=="revoked");
  view.append(link("‹ "+t("devices"),originLink("devices")));
  if(!d){view.append(muted(t("empty")));return}
  const user=indexByID(users),owner=user.get(directory.owners[d.id]);
  const list=active.sessions.filter(s=>s.deviceId===d.id);
  el("heading").textContent=display(d);
  const remove=l("移除设备","Remove device");
  const detail=l("将立即断开 "+list.length+" 个会话，从所有人的列表移除这台设备。需重新登录并登记才能加入。不会删除设备上的文件或卸载应用。",list.length+" sessions will end immediately. This device will disappear for everyone and require a new sign-in and enrollment. Files and apps will stay on the device.");
  view.append(card("",row(badge(d.online?t("online"):t("offline"),d.online?"ok":""),platform(d)," · ",appVersion(d,version,incompatibleVersions)),
    pair(l("设备码","Device ID"),d.id),pair(l("设备指纹","Device fingerprint"),node("code","",d.keyFingerprint)),pair(l("归属","Owner"),owner?memberLink(owner):"—"),pair(l("加入时间","Joined"),when(d.createdAt))),
    card(l("当前会话","Current sessions"),sessionList(list,indexByID(devices),user,directory)),
    card(remove,muted(detail),action(remove,async()=>{
      if(!await confirmAction(remove+" · "+display(d),detail,display(d)))return;
      await withReauth(()=>api("devices/"+encode(d.id)+"/revoke",{}));
      location.replace(originLink("devices"));
    },"danger")));
}
const method=s=>s.guest||s.authorization==="assistance"?l("远程协助","Assistance"):s.authorization?l("同账号","Account"):"—";
const transport=name=>name==="turn"?l("TURN 中转","TURN relay"):["direct","webrtc"].includes(name)?l("直连","Direct"):name==="relay"?l("加密中转","Encrypted relay"):"—";
function sessionList(list,device,user,directory){
  return listing([l("谁 → 哪台","Controller → Device"),l("方式","Method"),l("权限","Permissions"),l("路径","Route"),l("时长","Duration"),""],
    list.map(s=>{
      const who=(!s.guest&&user.get(directory.viewers[s.viewerId])?.displayName)||s.viewerName;
      const name=display(device.get(s.deviceId)||{name:s.deviceId});
      const caps=new Set(s.capabilities||[]);
      const permissions=[l("观看","View")];
      if(s.mode==="control")permissions.push(l("键鼠","Input"));
      if(caps.has("files"))permissions.push(l("文件","Files"));
      if(caps.has("clipboard"))permissions.push(l("剪贴板","Clipboard"));
      if(caps.has("terminal"))permissions.push(l("终端","Terminal"));
      return [who+" → "+name,method(s),permissions.join(" · "),badge(transport(s.route||s.transport),(s.route||s.transport)==="direct"?"ok":"warn"),
        duration(s.duration??Date.now()/1000-s.startedAt)+" · "+((s.bytes||0)/1048576).toFixed(2)+" MiB",
        action(l("断开","End"),async()=>{
          if(!await confirmAction(l("结束会话？","End session?"),who+" → "+name+" · "+l("此授权失效，需重新申请。","The controller must request access again.")))return;
          await api("admin/disconnect",{sessionId:s.id,deviceId:s.deviceId});
          await refresh();
        },"danger")];
    }));
}
async function sessions(){
  const [{devices},{users},{directory},active]=await Promise.all(["admin/devices","team/users","admin/directory","admin/sessions"].map(p=>api(p)));
  const result=node("div");
  const render=items=>result.replaceChildren(sessionList(items,indexByID(devices),indexByID(users),directory));
  render(active.sessions);
  view.append(muted(l("每 5 秒刷新。这里可以查看会话信息和断开会话，不显示远程画面。","Refreshes every 5 seconds. Review and end sessions here. Screen content is never displayed on this page.")),card("",result));
  polling=setInterval(async()=>{
    if(document.hidden||el("decision").open)return;
    try{render((await api("admin/sessions")).sessions);notice("")}
    catch(err){if(err.status===401||err.status===403)perform(refresh);else notice(STRINGS[locale].errors.generic)}
  },5000);
}


function saveFile(blob,name){
  const url=URL.createObjectURL(blob);
  const a=link("",url);
  a.download=name;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(url),10000);
}
async function logs(){
  const [{devices},{users},{directory}]=await Promise.all(["admin/devices","team/users","admin/directory"].map(p=>api(p)));
  const device=indexByID(devices),user=indexByID(users);
  const days=options([1,7,30,90,365].map(n=>[n,l("最近 "+n+" 天","Last "+n+" days")]));
  days.value=7;
  const who=peopleFilter(users);
  const labels={
    all:l("全部","All"),success:l("成功","Success"),denied:l("被拒绝","Denied"),
    wrong:l("验证码错误","Wrong code"),ended:l("被管理员断开","Ended by admin"),admin:l("管理操作","Administration")
  };
  const filter=options(Object.entries(labels));
  const titles={
    "session.start":l("已允许","Allowed"),"session.end":l("已结束","Ended"),"session.authorize":labels.denied,
    "assist_invite.redeem":labels.wrong,"assist_invite.lock":l("验证码错误，已锁定","Code locked"),
    "team.invitation.create":inviteLabel(),"team.invitation.revoke":l("作废邀请","Revoked invitation"),
    "team.user.logout":l("退出所有登录","Signed out all"),"device.revoke":l("移除设备","Removed device"),
    "relay_limits.update":l("更新中转设置","Relay settings changed"),"instance.auth_settings_update":l("更新安全策略","Security policy changed"),
    "instance.time_limits":l("更改时长上限","Changed time limits"),"instance.backup":l("生成备份","Created backup"),
    "admin.disconnect":labels.ended,"account.email_change":l("更换邮箱","Changed email")
  };
  const headings=[l("时间","Time"),l("事件","Event"),l("方式","Method"),l("路径","Route"),l("结果","Result")];
  const result=node("div");
  function eventRow(e){
    const admin=!/^(session\.|assist_invite\.)/.test(e.action);
    const actorID=admin?e.actor:!e.guest&&directory.viewers[e.actor];
    if(who.value && ![actorID,e.target,directory.owners[e.target]].includes(who.value))return;
    const status=e.action==="admin.disconnect"||e.endReason==="admin_disconnect"?"ended":admin?"admin":
      e.action.startsWith("assist_invite.")?"wrong":e.outcome==="denied"?"denied":"success";
    if(filter.value!=="all"&&status!==filter.value)return;
    const actor=user.get(actorID)?.displayName||e.viewerName||l("未知","Unknown");
    const name=device.has(e.target)?display(device.get(e.target)):user.get(e.target)?.displayName;
    const title=e.action!=="team.user.update"?titles[e.action]:e.roleChanged?l("更改角色","Role updated")+" · "+e.role:
      e.statusChanged&&e.disabled?l("停用账号","Disabled account"):l("更新成员","Member updated");
    return [when(e.time*1000),actor+(name?" → "+name:""),admin?labels.admin:method(e),transport(e.route||e.transport),status==="ended"?labels.ended:title||labels[status]];
  }
  const pagePath=before=>"admin/logs?days="+days.value+(before?"&before="+before:"");
  const csv=action(l("导出 CSV","Export CSV"),async()=>{
    const lines=[headings];
    let before;
    do{
      const response=await api(pagePath(before));
      for(const e of response.events){const values=eventRow(e);if(values)lines.push(values)}
      before=response.next;
    }while(before);
    const cell=v=>'"'+String(v).replace(/^[\s]*[=+@-]/,"'$&").replaceAll('"','""')+'"';
    saveFile(new Blob(["\ufeff"+lines.map(line=>line.map(cell).join(",")).join("\r\n")],{type:"text/csv;charset=utf-8"}),"connections.csv");
  },"primary");
  let batch=0;
  async function draw(before=0){
    const run=++batch;
    const response=await api(pagePath(before));
    if(run!==batch)return;
    result.replaceChildren(listing(headings,response.events.map(eventRow).filter(Boolean)),row(
      before?action(l("最新","Newest"),()=>draw()):null,
      response.next?action(l("下一页","Next"),()=>draw(response.next)):null));
  }
  for(const field of [days,who,filter])field.oninput=()=>perform(draw);
  view.append(card("",node("div","filters",days,who,filter,csv),result),
    muted(l("导出当前筛选的全部匹配记录，仅含时间、对象、方式、路径和结果。","Export includes all matches with time, participants, method, route and outcome only.")));
  await draw();
}
async function network(){
  const [limits,info,traffic]=await Promise.all(["admin/relay-limits","admin/system","admin/traffic"].map(p=>api(p)));
  const rate=(value,max)=>input({type:"number",min:0,max,step:"any",value:value||0,required:true});
  const total=rate(limits.totalBitsPerSecond/1e6,10000),screen=rate(limits.screenBitsPerSecond/1e6,10000);
  const files=rate(limits.fileBytesPerSecond/1048576,1024),quota=rate(limits.monthlyQuotaGB,1048576);
  quota.step="1";
  const relay=input({type:"checkbox",checked:!limits.disableRelay});
  const slow=input({type:"checkbox",checked:limits.slowDirectSwitch});
  const toggle=(control,text)=>node("label","inline",control,text);
  view.append(card(l("直连 · P2P","Direct · P2P"),
    pair(l("STUN 地址","STUN endpoint"),info.stun||t("off")),
    pair(l("直连成功率 · 7 天","Direct success · 7 days"),percent(info.summary.direct,info.summary.sessions)),
    pair(l("直连时长占比 · 7 天","Time on direct · 7 days"),percent(info.summary.directSeconds,info.summary.seconds)),
    ...routeReasons.filter(([code])=>info.summary.reasons[code]).map(([code,zh,en])=>pair(l("改走中转：","Relayed: ")+l(zh,en),info.summary.reasons[code]+l(" 次"," sessions"))),
    muted(l("统计 ","Based on ")+info.summary.sessions+l(" 次会话：不含 15 秒内结束的和选择只用中转的。只要直连过就算成功。"," sessions. Sessions under 15 seconds and those set to relay only are left out. A session counts as a success if it was direct at any time."))),
    diagnostics(info),card(l("加密中转","Encrypted relay"),form(async()=>{
      await api("admin/relay-limits",{disableRelay:!relay.checked,slowDirectSwitch:slow.checked,
        totalBitsPerSecond:Math.round(total.value*1e6),screenBitsPerSecond:Math.round(screen.value*1e6),
        fileBytesPerSecond:Math.round(files.value*1048576),monthlyQuotaGB:Number(quota.value)},"PUT");
      notice(t("saved"));
    },toggle(relay,l("直连失败时自动中转","Relay if a direct connection fails")),toggle(slow,l("直连很慢时自动中转","Relay when a direct connection is slow")),
      muted(l("关闭自动中转后，新会话直连失败将断开。限速只适用于中转，填 0 表示不限。","With fallback off, new sessions end if direct fails. Relay limits only. Use 0 for unlimited.")),
      grid(label(l("总带宽上限","Aggregate bandwidth")+" · Mbps",total),label(l("单会话画面","Screen per session")+" · Mbps",screen),
        label(l("单会话文件","Files per session")+" · MiB/s",files),label(l("每账号每月额度","Monthly quota per account")+" · GB",quota)),submit(t("save")))),
    card(l("中转节点","Relay node"),pair(location.host,badge(l("本机 · 在线","Local · Online"),"ok")),
      pair(l("中转会话","Relayed sessions"),traffic.relaySessions),pair(l("累计中转","Total relay"),(traffic.relayBytes/1e6).toFixed(2)+" MB"),pair(l("累计直连","Total P2P"),(traffic.p2pBytes/1e6).toFixed(2)+" MB")));
}
async function security(){
  const [value,info]=await Promise.all([api("admin/auth-settings"),api("admin/system")]);
  const number=(id,value,max)=>input({id,value,min:1,max,type:"number",required:true});
  el("ceilings").replaceChildren(
    label(l("协助码有效上限 · 分钟","Assistance code · max minutes"),number("assist",info.ceilings.assistMinutes,30)),
    label(l("新会话时长上限 · 小时","New session · max hours"),number("session",info.ceilings.sessionHours,168)));
  view.append(muted(l("服务器只能限制权限，被控端可设置更严格的策略。保存注册与时长设置需要邮箱验证码。","Hosts may impose stricter limits. An email code is required to save registration and time limits.")));
  el("security").hidden=false;
  renderSettings(value);
}
async function clients(){
  const info=await api("clients");
  const qr=Object.assign(node("img","qr"),{src:"/api/v1/clients/qr",alt:l("服务器二维码","Server QR code"),width:192,height:192});
  const get=(enabled,path,text)=>enabled?link(text,"/api/v1/clients/"+path,"button"):badge(text+l(" · 未提供"," · Unavailable"));
  view.append(card(l("让成员的 App 连上这台服务器","Connect members to this server"),
    node("div","onboard",info.fingerprint?qr:null,node("div","",
      pair(l("服务器地址","Origin"),row(info.origin,copy(info.origin))),
      pair(l("服务器指纹","Fingerprint"),info.fingerprint?row(node("code","",info.fingerprint),copy(info.fingerprint)):"—"),
      muted(l("二维码仅含地址和指纹。首次连接前请核对。","The code contains only origin and fingerprint. Verify them before connecting."))))),
    card(l("身份卡与客户端","Server card and clients"),
      muted(l("不方便扫码时，可分享服务器签名的身份卡。","Share the server-signed card when scanning is inconvenient.")),
      row(get(info.card,"card",l("生成身份卡","Server card")),get(info.macOS,"macos",l("Apple 芯片","Apple silicon")+" · .dmg"),
        get(info.macOSIntel,"macos-intel","Intel · .dmg"),get(info.android,"android","Android · .apk"))));
  el("enrollment").hidden=false;
}
async function maintenance(){
  const info=await api("admin/system");
  const password=()=>input({type:"password",required:true,minLength:16,maxLength:256,autocomplete:"new-password"});
  const create=password(),repeat=password(),check=password();
  const file=input({type:"file",required:true,accept:".ofb,application/octet-stream"});
  const result=node("div");
  async function post(path,body){
    const headers={"X-OpenField-Account-Context":context};
    if(typeof body==="string")headers["Content-Type"]="application/json";
    const response=await fetch("/api/v1/admin/backup"+path,{method:"POST",body,headers,redirect:"error",cache:"no-store"});
    if(!response.ok)throw new APIError(response.status,await response.json().catch(()=>null));
    return response;
  }
  const owner=principal.role==="owner";
  view.append(card(l("生成加密备份","Create encrypted backup"),
    muted(l("包含账号、设备与数据库设置。请另存证书、环境配置和中转配置。口令至少 16 个字符，无法找回。","Includes accounts, devices and database settings. Keep certificates, environment and relay configuration separately. Use at least 16 characters. The password cannot be recovered.")),
    owner?form(async()=>{
      if(create.value!==repeat.value){notice(l("两次口令不一致","Passwords do not match"));return}
      try{
        const response=await withReauth(()=>post("",JSON.stringify({password:create.value})));
        saveFile(await response.blob(),"openfield.ofb");
        notice(l("已生成加密备份","Encrypted backup ready"));
      }finally{create.value=repeat.value=""}
    },grid(label(l("备份口令","Password"),create),label(l("确认口令","Confirm password"),repeat)),submit(l("生成并下载","Create and download"))):badge(l("仅所有者可操作","Owner only"),"warn")),
    owner?card(l("验证备份文件","Verify backup"),muted(l("只读检查，最大 1 GiB。不会修改当前数据库。","Read-only verification, up to 1 GiB. The active database stays unchanged.")),
      form(async()=>{
        const payload=new FormData();
        payload.append("password",check.value);payload.append("backup",file.files[0]);
        result.replaceChildren();
        try{
          const response=await withReauth(()=>post("/verify",payload));
          const summary=await response.json();
          result.append(pair(badge(l("验证通过","Verified"),"ok"),summary.name+" · "+summary.users+" "+l("成员","members")+" · "+summary.devices+" "+t("devices")));
        }finally{check.value=""}
      },grid(label(l("备份文件","Backup"),file),label(l("备份口令","Password"),check)),submit(l("验证","Verify"))),result):null,
    card(l("从备份恢复","Restore from backup"),
      node("details","",node("summary","",l("查看步骤","Show steps")),
        muted(l("先停服并保留当前数据目录。将口令放入仅本机所有者可读的文件，替换下方路径后执行，再重新启动。","Stop the service and keep a copy of the data directory. Use a private password file. Substitute the paths below, run, then restart.")),
        node("code","","openfieldremote-server --restore openfield.ofb /path/to/openfield.db < /path/to/password-file"))),
    card(l("升级","Upgrade"),pair(l("当前版本","Installed"),info.version),info.availableVersion?pair(l("可用版本","Available"),info.availableVersion):null,
      info.releaseNotes?muted(info.releaseNotes):null,
      pair(l("升级时自动备份","Automatic upgrade backup"),badge(info.autoBackup?t("on"):t("off"),info.autoBackup?"ok":"")),
      muted(l("在服务器上设置 OPENFIELD_BACKUP_PASSWORD_FILE，版本变更时会在打开数据库前将加密备份保存到同一目录。","Set OPENFIELD_BACKUP_PASSWORD_FILE on the server to save an encrypted copy beside the database before opening it on version changes.")),
      muted(l("升级前先生成并验证备份，再停服、替换服务器程序、重启并检查网络。","Create and verify a backup, stop the server, replace its binary, restart and check the network."))));
}
async function about(){
  const [info,server]=await Promise.all([api("admin/system?modules=1"),api("server-info")]);
  view.append(card(t("product")+" · "+info.version,
    pair(l("运行环境","Platform"),info.platform+" · "+info.go),
    pair(l("已运行","Uptime"),duration((info.time-Date.parse(info.started))/1000)),
    pair(l("数据目录","Data directory"),info.dataDir),
    pair(l("数据库大小","Database size"),(info.databaseSize/1048576).toFixed(2)+" MiB"),
    pair(l("HTTPS 证书到期","HTTPS certificate expires"),when(info.expires)),
    pair(l("实例指纹","Fingerprint"),node("code","",server.fingerprint||"—"))),
    card(l("第三方声明","Third-party notices"),
      node("details","",node("summary","",l("第三方组件","Third-party components")),...(info.modules||[]).map(name=>node("div","module",name)))));
}

applyLocale();
try{
  const snapshot=JSON.parse(sessionStorage.getItem("openfield.admin.counters"));
  if(snapshot){shell();if(!page)view.append(counters(snapshot))}
}catch{}
window.addEventListener("pagehide",()=>{clearInterval(polling);forgetSecret()});
window.addEventListener("pageshow",()=>perform(refresh));
document.addEventListener("visibilitychange",()=>{if(document.hidden)forgetSecret()});
