// Small entry point for the hosted web client. Load the media stack only
// when a viewer identity or a session is needed.
(() => {
  "use strict";
  const root = document.getElementById("web");
  const $ = selector => root.querySelector(selector);
  const storage = {
    read(key) { try { return localStorage.getItem(key); } catch { return null; } },
    put(key, value) {
      try { value == null ? localStorage.removeItem(key) : localStorage.setItem(key, value); } catch {}
    }
  };
  const i18n = window.openFieldLanguage;
  const snapshotKey = "openfield.web.directory";
  const dismissalKey = "openfield.web.download";
  const contextHeader = "X-OpenField-Account-Context";
  const {t} = i18n;
  const esc = value => String(value ?? "").replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const name = d => d.alias || d.name;
  const pathFor = d => "/devices/" + encodeURIComponent(d.id);
  const isDevicePage = () => location.pathname === "/devices" || location.pathname.startsWith("/devices/");
  const isPublic = () => ["/assist", "/download"].includes(location.pathname);
  const instance = () => ["go.openfieldremote.com", "openfieldremote.com"].includes(location.hostname)
    ? t("官方服务", "Official service") : config?.instance?.name || "";
  const secure = window.isSecureContext && (location.protocol === "https:" ||
    ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname));
  const networkError = () => t("暂时无法连接服务器，请检查网络后重试。", "Server unavailable. Check your connection and retry.");
  const expired = new URLSearchParams(location.search).get("invite") === "expired";
  const loginEmail = new URLSearchParams(location.search).get("email");
  let pendingEmail = loginEmail || "", keepLogin = true;
  let user = null, config = null, devices = [], controllers = [], verified = false, loaded = false;
  let search = "", filter = "all", refreshJob, viewerJob, busy = false;
  let countdown, resendAt = 0, generation = 0;
  let fragment = location.hash.startsWith("#assist=") ? location.hash : "";
  if (fragment || loginEmail) history.replaceState(null, "", location.pathname);

  // A directory snapshot is for painting only. Never cache account proofs,
  // session IDs, tokens, host keys, invitation material or screen pixels.
  function cache() {
    if (!user || !storage.read(snapshotKey)) return;
    const {userId, displayName, role} = user;
    storage.put(snapshotKey, JSON.stringify({
      user: {userId, displayName, role},
      devices: devices.slice(0, 100).map(({id, alias, name, online, platform, version, lastSeenAt, lastConnectedAt, accountAccess, viewers}) =>
        ({id, alias, name, online, platform, version, lastSeenAt, lastConnectedAt, accountAccess, viewers}))
    }));
  }

  function clearSnapshot() {
    storage.put(snapshotKey, null);
    devices = [];
    controllers = [];
    previews.clear();
    user = null;
    verified = loaded = false;
    search = "";
    filter = "all";
    generation++;
  }

  function viewer() {
    if (!viewerJob) {
      const scripts = document.getElementById("viewer-scripts").content.querySelectorAll("script");
      viewerJob = Promise.all(Array.from(scripts, original => new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = original.src;
        script.async = false;
        script.onload = resolve;
        script.onerror = reject;
        document.head.append(script);
      }))).then(() => window.openFieldViewer);
    }
    return viewerJob;
  }

  function post(path, data, send = fetch) {
    return send("/api/v1/" + path, {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data)
    });
  }

  async function apiFetch(path, opts = {}) {
    const expected = config?.accountContext;
    if (!verified || !expected || new URL(path, location.href).origin !== location.origin) throw new Error(networkError());
    const headers = new Headers(opts.headers);
    headers.set(contextHeader, expected);
    const response = await fetch(path, {...opts, headers});
    if (response.headers.get(contextHeader) !== expected || config.accountContext !== expected) {
      void refresh();
      throw new Error(t("登录已变化，请重试。", "Your session changed. Try again."));
    }
    return response;
  }

  function setLanguage(value) {
    i18n.set(value);
    render();
  }

  function updateUser(patch) {
    if (!user) return;
    user = {...user, ...patch};
    cache();
    if ($(".web-avatar")) $(".web-avatar").textContent = initial();
  }

  function go(path, replace = false) {
    if (busy || !/^\/(?!\/)/.test(path)) return;
    history[replace ? "replaceState" : "pushState"](null, "", path);
    render();
    scrollTo(0, 0);
    if (isDevicePage() && !loaded && verified) void refresh();
  }

  const initial = () => Array.from(user?.displayName || user?.username || "?")[0].toUpperCase();
  const brand = () => `<a class="web-logo" href="/devices" data-go><img alt="" width="34" height="34" src="/openfield-logo-192.png">${t("开野远程","OpenFieldRemote")}</a>`;
  const link = (path, label) => `<a href="${path}" data-go ${location.pathname.startsWith(path) ? 'aria-current="page"' : ""}>${label}</a>`;
  function heading() {
    return `<header class="web-top"><div>${brand()}
      <nav>${user ? link("/devices", t("我的设备", "Devices")) : ""}
        ${link("/assist", t("远程协助", "Assist"))}
        ${user ? link("/history", t("连接记录", "History")) : ""}
        ${link("/download", t("下载 App", "Download"))}
      </nav>
      ${user ? `<details class="web-profile"><summary class="web-avatar" aria-label="${t("账号菜单", "Account menu")}">${esc(initial())}</summary>
        <div><strong>${esc(user.displayName)}</strong>
        ${link("/account", t("账号与安全", "Account & security"))}
        ${["admin","owner"].includes(user.role) ? `<a href="/admin/">${t("管理后台", "Admin console")}</a>` : ""}
        <button id="web-logout">${t("退出登录", "Sign out")}</button></div></details>`
        : link("/login", t("登录", "Sign in"))}</div></header>`;
  }

  function notice(message = "") {
    const banner = $("#web-notice");
    if (banner) {
      banner.textContent = message;
      banner.hidden = !message;
    }
  }

  function render() {
    clearInterval(countdown);
    document.documentElement.lang = i18n.locale();
    document.title = t("开野远程", "OpenFieldRemote");
    if (!user && !isPublic()) {
      if (location.pathname !== "/login/code" || !resendAt) history.replaceState(null, "", "/login");
      return loginPage();
    }
    if (location.pathname === "/" || location.pathname.startsWith("/login") || location.pathname.startsWith("/session/")) {
      history.replaceState(null, "", "/devices");
    }
    root.innerHTML = heading() + '<main class="web-main"><div id="web-notice" role="status" hidden></div><div id="web-page"></div></main>';
    $("#web-logout")?.addEventListener("click", logout);
    if (location.pathname === "/devices") return directory();
    if (isDevicePage()) return detail();
    if (location.pathname === "/assist") return assistPage();
    if (!verified && !isPublic()) return;
    window.renderAccountPage({
      root: $("#web-page"), path: location.pathname, user, t, go, logout, setLanguage,
      updateUser, apiFetch, version:config?.version
    });
  }

  function signInError(data) {
    const wait = data.retryAfter || 60;
    const left = data.attemptsLeft || 0;
    return ({
      invalid_email: t("请输入正确的邮箱地址。", "Enter a valid email address."),
      registration_closed: t("该邮箱未获注册许可，请联系管理员。", "Ask your administrator for an invitation."),
      rate_limited: t("请求过多，请在 {1} 秒后重试。", "Too many requests. Retry in {1}s.", wait),
      locked: t("请在 {1} 秒后重试。", "Try again in {1}s.", wait),
      invalid_code: t("验证码有误，还可尝试 {1} 次。", "Incorrect code. {1} attempts left.", left),
      code_expired: t("验证码已过期，请重新获取。", "Code expired. Request another one."),
      mail_unavailable: t("暂时无法发送邮件，请联系管理员。", "Email unavailable. Contact your administrator."),
      account_disabled: t("账号已停用。", "This account has been disabled.")
    })[data.error] || networkError();
  }

  function loginPage() {
    const code = location.pathname === "/login/code";
    root.innerHTML = `<div class="web-center"><form id="web-login" class="web-card">
      ${brand()}<div class="web-instance">${esc([instance(), location.origin].filter(Boolean).join(" · "))}</div>
      <h1>${code ? t("输入验证码", "Enter the code") : t("登录或注册", "Sign in or sign up")}</h1>
      ${code ? `<p>${esc(t("已发送到 {1}", "Sent to {1}", pendingEmail))}</p>
        <div class="web-digits"><input id="web-code" autocomplete="one-time-code" aria-label="${t("6 位验证码","6-digit code")}" inputmode="numeric" required pattern="[0-9]{6}">
          <div aria-hidden="true">${"<span></span>".repeat(6)}</div></div>
        <label class="web-check"><input type="checkbox" id="web-remember" ${keepLogin ? "checked" : ""}> ${t("在这个浏览器保持登录","Keep me signed in on this browser")}</label>
        <div class="web-pair"><button type="button" id="web-resend"></button>
        <button type="button" id="web-change">${t("更换邮箱", "Change email")}</button></div>
        <small>${t("验证码 10 分钟内有效。公共电脑请取消保持登录。","Valid for 10 minutes. Uncheck on shared computers.")}</small>`
        : `<label for="web-email">${t("邮箱", "Email")}</label>
          <input type="email" required maxlength="64" autocomplete="email" id="web-email" placeholder="name@example.org" value="${esc(pendingEmail)}" ${secure ? "" : "disabled"}>`}
      <div id="web-notice" role="alert" hidden></div>
      <button class="web-button primary" type="submit" ${secure ? "" : "disabled"}>${code ? t("登录","Sign in") : t("下一步","Next")}</button>
      ${code ? "" : `<small>${t("新邮箱会按服务器设置自动注册。继续即表示同意用户协议和隐私政策。","New addresses register automatically if allowed. By continuing you accept the user agreement and privacy policy.")}</small>`}
      <div class="web-pair"><select aria-label="${t("语言","Language")}" id="web-language">
        ${i18n.options()}
      </select>${link("/assist", t("远程协助", "Assist"))}</div>
    </form></div>`;
    $("#web-language").value = i18n.choice();
    $("#web-language").onchange = e => setLanguage(e.target.value);
    if (!secure) return notice(t("远程访问需要 HTTPS，请使用安全地址打开。", "Remote access requires HTTPS. Open the secure address."));
    $("#web-login").onsubmit = submitLogin;
    if (!code) {
      if (expired) notice(t("邀请已过期，请联系管理员重新邀请。","This invitation expired. Ask an administrator to send a new one."));
      $("#web-email").oninput = e => { pendingEmail = e.target.value; };
      return;
    }
    $("#web-remember").onchange = e => { keepLogin = e.target.checked; };
    $("#web-code").focus();
    displayDigits("");
    $("#web-code").oninput = e => {
      e.target.value = e.target.value.replace(/\D/g, "").slice(0, 6);
      displayDigits(e.target.value);
      if (e.target.value.length === 6) e.target.form.requestSubmit();
    };
    $("#web-change").onclick = () => go("/login", true);
    $("#web-resend").onclick = submitLogin;
    const tick = () => {
      const s = Math.ceil((resendAt - Date.now()) / 1000);
      $("#web-resend").disabled = s > 0;
      $("#web-resend").textContent = s > 0 ? t("重新获取（{1} 秒）", "Resend ({1}s)", s) : t("重新获取","Resend");
    };
    tick();
    countdown = setInterval(tick, 1000);
  }

  function displayDigits(digits) {
    root.querySelectorAll(".web-digits span").forEach((box,i) => {
      box.textContent = digits[i] || "";
      box.classList.toggle("current", i === digits.length);
    });
  }

  async function submitLogin(e) {
    e.preventDefault();
    const form = $("#web-login");
    if (form.inert || !secure) return;
    form.inert = true;
    notice();
    const code = e.target === $("#web-resend") ? "" : $("#web-code")?.value;
    const email = ($("#web-email")?.value || pendingEmail).trim();
    const remember = !!$("#web-remember")?.checked;
    try {
      const response = await post(code ? "auth/email-login" : "auth/email-code", code
        ? {email, code, remember, browser:true, clientName: browserName()}
        : {email, locale:i18n.mailLocale()});
      const data = await response.json();
      if (!response.ok || !(code ? data.authenticated : data.sent)) {
        if ($("#web-code")) { $("#web-code").value = ""; displayDigits(""); }
        return notice(signInError(data));
      }
      if (!code) {
        pendingEmail = email;
        resendAt = Date.now() + (data.resendAfter || 60) * 1000;
        return go("/login/code", true);
      }
      pendingEmail = "";
      resendAt = 0;
      clearSnapshot();
      storage.put(snapshotKey, remember ? "{}" : null);
      await refresh();
    } catch { notice(networkError()); }
    finally {
      form.inert = false;
      $("#web-code")?.focus();
    }
  }

  function browserName() {
    return t("浏览器","Browser") + " · " + (navigator.userAgentData?.platform || navigator.platform || "Web").slice(0, 40);
  }

  async function logout() {
    try {
      const res = await post("auth/forget", {browser:true}, apiFetch);
      if (!res.ok) throw new Error();
      if (!(await apiFetch("/api/v1/auth/logout", {method:"POST"})).ok) throw new Error();
      clearSnapshot();
      location.replace("/login");
    } catch { notice(networkError()); }
  }


  const platform = d => ({darwin:"macOS", windows:"Windows", linux:"Linux"})[d.platform] || d.platform;
  const when = timestamp => timestamp && Date.parse(timestamp) > 0
    ? new Date(timestamp).toLocaleString(i18n.locale(), {dateStyle:"medium", timeStyle:"short"}) : "—";
  function status(d) {
    if (!d.online) return `<span class="web-status offline">${t("离线","Offline")}</span>`;
    return `<span class="web-status ${d.viewers ? "active" : ""}">${d.controllerName ? t("正被控制","In control")
      : d.viewers ? t("使用中","In use") : t("在线","Online")}</span>`;
  }

  function activity(d) {
    if (!d.viewers || !d.online) return d.online ? t("可连接","Available") : when(d.lastSeenAt);
    const minutes = Math.max(1, Math.floor((Date.now() - Date.parse(d.controlStartedAt)) / 60000));
    const detail = d.controllerName ? t("{1} 正在控制", "{1} is controlling", d.controllerName)
      : t("{1} 人正在连接", "{1} connected", d.viewers);
    return Number.isFinite(minutes) ? detail + t(" · {1} 分钟", " · {1} min", minutes) : detail;
  }

  // Only host-supplied desktop pictures. Keep them in this tab, outside the
  // directory snapshot. A missing picture leaves the previous one intact.
  const previews = new Map();
  function rememberWallpaper(account, device, wallpaper) {
    if (!verified || !account || account !== user?.userId || !device || !wallpaper) return;
    previews.delete(device.id);
    if (previews.size >= 12) previews.delete(previews.keys().next().value);
    previews.set(device.id, wallpaper);
  }

  function preview(d) {
    const wallpaper = verified && previews.get(d.id);
    return `<div class="web-preview ${d.online ? "" : "offline"}" aria-hidden="true">
      ${wallpaper ? `<img alt="" src="${esc(wallpaper)}">` :
        `<svg viewBox="0 0 200 112.5">
          <circle cx="142" cy="42" r="13.5" fill="#fff"/>
          <path fill="#9adcdf" d="M0 107C60 112 110 24 145 51Q178 73 200 45V113H0Z"/>
          <path fill="#60d3d9" d="M200 98C140 112 90 42 55 63Q22 78 0 63V113H200Z"/>
          <path fill="#40b4c4" d="M0 89C60 112 110 60 145 75Q178 82 200 81V113H0Z"/>
          <path fill="#3a86c8" d="M200 80C140 112 90 78 55 88Q22 87 0 99V113H200Z"/>
        </svg>`}</div>`;
  }

  function directory() {
    const banner = Number(storage.read(dismissalKey)) > Date.now() ? "" :
      `<div class="web-banner"><span>${t("下载 Mac 或安卓 App，获得更流畅的远控体验。","Get smoother remote control with the Mac or Android app.")}</span>
        ${link("/download",t("去下载","Download"))}<button id="web-dismiss" aria-label="${t("关闭","Dismiss")}">×</button></div>`;
    $("#web-page").innerHTML = `${banner}
      <div class="web-tools"><h1>${t("我的设备","My devices")}</h1><span id="web-count"></span>
      <input type="search" id="web-search" placeholder="${t("搜索设备","Search devices")}" aria-label="${t("搜索设备","Search")}" value="${esc(search)}">
      <div class="web-switch">
      ${[["all",t("全部","All")],["online",t("在线","Online")],["offline",t("离线","Offline")]].map(
        ([id, label]) => `<button data-filter="${id}">${label}</button>`).join("")}</div>
      </div><div class="web-grid"></div>`;
    $("#web-dismiss")?.addEventListener("click", e => {
      storage.put(dismissalKey, Date.now() + 30 * 86400000);
      e.target.parentNode.remove();
    });
    $("#web-search").oninput = e => { search = e.target.value; renderCards(); };
    $(".web-switch").onclick = e => {
      if (!e.target.dataset.filter) return;
      filter = e.target.dataset.filter;
      renderCards();
    };
    renderCards();
  }

  function renderCards() {
    const online = devices.filter(d => d.online).length + controllers.filter(d => d.online).length;
    $("#web-count").textContent = t("在线 {1} · 离线 {2}", "{1} online · {2} offline", online, devices.length+controllers.length-online);
    for (const button of root.querySelectorAll("[data-filter]")) button.setAttribute("aria-pressed", button.dataset.filter === filter);
    const filtered = devices.filter(d => [d.name, d.alias, d.platform, d.id].join(" ").toLowerCase().includes(search.toLowerCase().trim())
      && (filter === "all" || d.online === (filter === "online")));
    const phones = controllers.filter(d => [d.name, d.platform].join(" ").toLowerCase().includes(search.toLowerCase().trim())
      && (filter === "all" || d.online === (filter === "online")));
    const grid = $(".web-grid");
    const focus = grid.contains(document.activeElement) && document.activeElement.getAttribute("href");
    grid.innerHTML = filtered.map(d =>
      `<a class="web-device" data-go href="${esc(pathFor(d))}">${preview(d)}
        <div><strong>${esc(name(d))}</strong>${status(d)}</div>
        <small>${esc(platform(d))} · ${esc(activity(d))}</small></a>`).concat(phones.map(d =>
      `<div class="web-device web-phone"><div><strong>${esc(d.name)}</strong>${status(d)}</div>
        <small>${esc(d.platform)} · ${d.online ? t("手机和平板","Phones and tablets") : esc(activity(d))}</small></div>`)).join("") ||
      (loaded ? `<div class="web-empty">${devices.length ? t("没有匹配的设备","No matching devices") :
        t("暂时没有设备。在 Mac 上登录同一账号并开启共享即可加入。","No devices yet. Sign in on a Mac and enable sharing to add it here.")}</div>` : "");
    if (focus) Array.from(grid.children).find(item => item.getAttribute("href") === focus)?.focus({preventScroll:true});
  }

  // Match protocol.DeviceNumber. Keep the stable ID for routing and signed
  // shares. The shorter display number alone never identifies a trusted host.
  async function deviceNumber(id) {
    if (/^[1-9]\d{8}$/.test(id)) return id;
    const bytes = new TextEncoder().encode("openfield-device-number-v1\n" + id);
    const hash = await crypto.subtle.digest("SHA-256", bytes);
    return String(100000000n + new DataView(hash).getBigUint64(0) % 900000000n);
  }

  async function matchesDevice(requested, share, agentKey) {
    if (!share?.deviceId || !agentKey || share.agentKey !== agentKey) return false;
    if (requested === share.deviceId) return true;
    return /^[1-9]\d{8}$/.test(requested) && requested === await deviceNumber(share.deviceId);
  }

  function detail() {
    const d = devices.find(d => pathFor(d) === location.pathname);
    const back = link("/devices", "‹ " + t("我的设备","My devices"));
    const page = $("#web-page");
    if (!d) {
      page.innerHTML = back + (loaded ? `<p>${t("设备已移除或无权访问。","Device removed or inaccessible.")}</p>` : "");
      return;
    }
    const watch = d.online && user.role !== "auditor";
    const control = watch && d.accountAccess === "control";
    const url = "openfieldremote://connect/" + encodeURIComponent(d.id) + "?origin=" + encodeURIComponent(location.origin);
    const properties = [[t("设备码","Device ID"),"—"],[t("系统","System"),platform(d)],
      [t("App 版本","App version"),d.version || "—"],[t("最近连接","Last connection"),when(d.lastConnectedAt)]];
    const focus = document.activeElement.id;
    page.innerHTML = `${back}<h1>${esc(name(d))} ${status(d)}</h1>
      <div class="web-detail"><section>${preview(d)}
        ${d.viewers ? `<p class="web-warning">${esc(activity(d))} · ${t("建议选择观看模式。","Consider viewing only.")}</p>` : ""}
        <div class="web-actions">
        ${control ? `<a class="web-button primary" id="web-open-app" href="${esc(url)}">${t("用开野远程 App 打开","Open in app")}</a>
          <button class="web-button" id="web-connect">${t("在浏览器中连接","Connect in browser")}</button>` : ""}
        ${watch ? `<button class="web-button" id="web-watch">${t("观看模式","View only")}</button>` : ""}
        </div>
        <p>${t("浏览器支持观看、控制和文件传输，具体功能取决于被控端授权。","View, control and transfer files as allowed by the host.")}</p></section>
        <section class="web-card"><h2>${t("设备信息","Device information")}</h2>
          <dl>${properties.map(([title,value]) => `<dt>${title}</dt><dd>${esc(value)}</dd>`).join("")}</dl></section></div>`;
    const number = page.querySelector("dd");
    deviceNumber(d.id).then(value => {
      number.textContent = value.replace(/(\d{3})(?=\d)/g,"$1 ");
    }).catch(() => {});
    $("#web-connect")?.addEventListener("click", () => start({device:d, control:true}));
    $("#web-watch")?.addEventListener("click", () => start({device:d, control:false}));
    $("#web-open-app")?.addEventListener("click", () => {
      const id = setTimeout(() => {
        if (!document.hidden && location.pathname === pathFor(d)) go("/download");
      }, 1600);
      document.addEventListener("visibilitychange", () => clearTimeout(id), {once:true});
    });
    if (focus) document.getElementById(focus)?.focus({preventScroll:true});
  }

  // The text of a copied invitation in any language: an optional server, a
  // device code and a six-digit code.
  function splitInvitation(text) {
    if (text.length > 2048) return null;
    const line = text.trim().replace(/\s+/g," ") + " ";
    const found = /(?:^|\D)(\d{3} ?\d{3} ?\d{3})\D(?:.*?\D)?(\d{3} ?\d{3})\D/.exec(line);
    if (!found) return null;
    const hosts = line.slice(0, line.indexOf(found[1])).split(" ")
      .filter(word => /^(https:\/\/)?([a-z0-9-]+\.)*[a-z0-9-]*[a-z0-9](:\d{1,5})?\/?$/i.test(word) && /[.:]/.test(word));
    return {host:(hosts.pop() || "").replace(/^https:\/\/|\/$/gi,"").toLowerCase(),
      id:found[1].replace(/ /g,""), code:found[2].replace(/ /g,"")};
  }

  const grouped = value => value.replace(/\D/g,"").slice(0,9).replace(/(\d{3})(?=\d)/g,"$1 ");

  function assistPage() {
    $("#web-page").innerHTML = `<form class="web-card" id="web-assist">
      <h1>${t("协助别人","Help someone")}</h1>
      <p>${t("请对方打开开野远程的“远程协助”，把设备码和验证码告诉你。","Ask them to open Remote assistance in OpenFieldRemote and tell you the device code and the code.")}</p>
      <label><span>${t("对方设备码","Their device code")}</span><input id="web-invite" type="text" required autocomplete="off" inputmode="numeric" placeholder="${t("9 位数字","9 digits")}"></label>
      <label><span>${t("验证码","Verification code")}</span><input class="web-code" id="web-assist-code" type="text" required pattern="[0-9]{6}" autocomplete="off" inputmode="numeric" placeholder="······"></label>
      <div class="web-radio"><label><input type="radio" name="access" value="control" checked> ${t("控制","Control")}</label>
      <label><input type="radio" name="access" value="watch"> ${t("仅观看","View only")}</label></div>
      <button class="web-button primary" type="submit" ${secure ? "" : "disabled"}>${t("连接","Connect")}</button>
      <small>${t("浏览器只能协助别人。要让别人帮你，请在 Mac 上安装开野远程。","To receive assistance, install OpenFieldRemote on your Mac.")}</small>
    </form>`;
    if (!secure) return notice(t("远程协助需要 HTTPS。","Assistance requires HTTPS."));
    const id = $("#web-invite"), code = $("#web-assist-code");
    id.oninput = () => {
      const pasted = splitInvitation(id.value);
      if (pasted) {
        notice(pasted.host && pasted.host !== location.host
          ? t("这个邀请属于另一台服务器：{1}","This invitation belongs to another server: {1}",pasted.host) : "");
        code.value = pasted.code;
      }
      id.value = grouped(pasted ? pasted.id : id.value);
    };
    id.onpaste = e => {
      const text = e.clipboardData?.getData("text") || "";
      if (!splitInvitation(text)) return;
      e.preventDefault();
      id.value = text;
      id.oninput();
    };
    code.oninput = () => { code.value = code.value.replace(/\D/g,"").slice(0,6); };
    $("#web-assist").onsubmit = async e => {
      e.preventDefault();
      const form = e.target;
      if (form.inert) return;
      const device = id.value.replace(/ /g,"");
      if (!/^\d{9}$/.test(device)) return notice(t("请检查设备码。","Check the device ID."));
      form.inert = true;
      notice();
      try {
        const typed = code.value;
        code.value = "";
        const response = await post("assist/redeem", {id:device, code:typed});
        const result = await response.json();
        if (!form.isConnected) return;
        if (!response.ok) return notice(({
          invite_expired:t("用这组号码找不到设备。请核对设备码，并向对方要新的验证码。","No device found with these codes. Check the device code and ask for a new code."),
          rate_limited:t("尝试过多，请稍后再试。","Too many attempts. Try again later."),
          invite_locked:t("输错次数过多，请对方刷新验证码。","Too many attempts. Ask for a new code."),
          device_offline:t("对方已离线。","Device offline.")
        })[result.error] || signInError(result));
        if (!await matchesDevice(device, result.share, result.agentKey)) return notice(networkError());
        if (!form.isConnected) return;
        await start({invitation:{version:2, share:result.share, code:typed}, assisted:device, control:form.access.value === "control"});
      } catch { notice(networkError()); }
      finally { form.inert = false; }
    };
  }


  function refresh() {
    if (!refreshJob) refreshJob = synchronize().finally(() => { refreshJob = null; });
    return refreshJob;
  }

  async function getConfig() {
    const response = await fetch("/api/v1/config", {cache:"no-store"});
    if (!response.ok) throw new Error();
    const result = await response.json();
    if (typeof result.authenticated !== "boolean" || typeof result.authenticationRequired !== "boolean") throw new Error();
    return result;
  }

  async function synchronize() {
    const epoch = generation;
    try {
      let next = await getConfig();
      if (epoch !== generation) return;
      if (next.localDirect || !next.authenticationRequired) {
        root.remove();
        return viewer();
      }
      if (!next.authenticated && storage.read(snapshotKey)) {
        const resume = async () => {
          // A concurrent tab may have refreshed the shared cookie already.
          if (navigator.locks && (next = await getConfig()).authenticated) return;
          if (epoch !== generation || !storage.read(snapshotKey)) return;
          const response = await post("auth/resume", {browser:true, clientName:browserName()});
          if (response.ok) {
            next = await getConfig();
            if (!next.authenticated) throw new Error();
          } else if (response.status !== 401 || (await response.json()).error !== "resume_invalid") throw new Error();
        };
        if (navigator.locks) await navigator.locks.request("openfield-web-resume", resume);
        else await resume();
      }
      if (epoch !== generation) return;
      const changed = config?.accountContext !== next.accountContext;
      config = next;
      if (!next.authenticated) {
        if (user || storage.read(snapshotKey)) clearSnapshot();
        if (!busy && (!root.children.length || changed)) render();
        return;
      }
      if (!next.principal?.userId || !next.accountContext) throw new Error();
      if (changed || user?.userId !== next.principal.userId) previews.clear();
      if (user?.userId !== next.principal.userId) {
        devices = [];
        controllers = [];
        loaded = false;
      }
      user = next.principal;
      verified = true;
      cache();
      if (!busy && (changed || !root.children.length)) render();
      if (!busy) await refreshDevices();
      if (changed && user.role !== "auditor" && secure && !busy && !fragment) {
        // Fresh identity enrollment has a five-minute window. Do not put
        // the crypto/storage probes or the viewer bundle on the render path.
        viewer().then(client => {
          if (verified && !busy && next.accountContext === config.accountContext) return client.enroll(config);
        }).catch(() => {});
      }
    } catch {
      if (!root.children.length) {
        root.innerHTML = `<div class="web-center"><div class="web-card">${brand()}<p>${networkError()}</p>
          <button class="web-button" id="web-retry">${t("重试","Retry")}</button></div></div>`;
        $("#web-retry").onclick = refresh;
      } else notice(networkError());
    }
  }

  async function refreshDevices() {
    if (!verified) return;
    const response = await apiFetch("/api/v1/devices", {cache:"no-store"});
    if (!response.ok) throw new Error();
    const reply = await response.json(), list = reply.devices;
    if (!verified || !Array.isArray(list)) return;
    devices = list.filter(d => d.status === "active").sort((a,b) => Number(b.online) - Number(a.online));
    for (const id of previews.keys()) if (!devices.some(d => d.id === id)) previews.delete(id);
    // Phones and tablets signed in to this account. They cannot be controlled.
    controllers = Array.isArray(reply.controllers) ? reply.controllers : [];
    loaded = true;
    cache();
    if (busy || !isDevicePage()) return;
    notice();
    if (location.pathname === "/devices") renderCards();
    else detail();
  }

  async function start({device, control, invitation, shareFragment, assisted}) {
    if (busy || !secure) return;
    busy = true;
    const overlay = document.createElement("dialog");
    overlay.className = "web-wait";
    overlay.innerHTML = `<strong>${t("正在建立安全连接…","Establishing a secure connection…")}</strong>
      <button class="web-button">${t("取消","Cancel")}</button>`;
    root.append(overlay);
    overlay.showModal();
    const cancel = () => {
      busy = false;
      overlay.remove();
      window.openFieldViewer?.cancel();
    };
    overlay.oncancel = cancel;
    overlay.querySelector("button").onclick = cancel;
    try {
      const expected = user?.userId;
      if (!config || (device && !verified)) await refresh();
      if (!config || (device && (!verified || expected !== user?.userId))) throw new Error();
      // Never use a cached key or stale permissions to authorize a connection.
      if (device) {
        await refreshDevices();
        device = devices.find(d => d.id === device.id && d.online);
        if (!device?.identityKey || (control && device.accountAccess !== "control")) throw new Error();
      }
      const client = await viewer();
      if (!overlay.isConnected || !overlay.open) return;
      const opened = await client.start({
        config, device, control, invitation, shareFragment, t,
        stillPending: () => overlay.isConnected && overlay.open,
        onEnd({title, summary, wallpaper, wrongCode}) {
          rememberWallpaper(expected, device, wallpaper);
          root.inert = false;
          busy = false;
          if (assisted && wrongCode) {
            go("/assist", true);
            $("#web-invite").value = assisted;
            $("#web-invite").oninput();
            $("#web-assist-code").focus();
          } else {
            go(user ? "/devices" : "/assist", true);
          }
          notice([title, summary].filter(Boolean).join(" · "));
        }
      });
      if (!overlay.open) return;
      overlay.remove();
      if (opened) {
        root.inert = true;
        history.pushState(null, "", "/session/current");
      } else busy = false;
    } catch {
      if (!overlay.open) return;
      cancel();
      if (!user && !isPublic()) render();
      notice(t("连接失败，请检查网络和浏览器安全设置后再试。","Connection failed. Check your network and browser security settings."));
    }
  }

  root.addEventListener("click", e => {
    if (e.target.closest("a[data-go]") && !e.ctrlKey && !e.metaKey && !e.shiftKey) {
      e.preventDefault();
      go(e.target.closest("a").pathname);
    }
    const menu = $(".web-profile");
    if (menu && !menu.contains(e.target)) menu.open = false;
  });
  window.addEventListener("popstate", () => {
    if (busy) {
      $(".web-wait")?.querySelector("button").click();
      window.openFieldViewer?.cancel();
    }
    render();
  });

  if (location.hash.startsWith("#native-handoff=") || new URLSearchParams(location.search).has("view")) {
    root.remove();
    void viewer();
    return;
  }
  try {
    const snapshot = JSON.parse(storage.read(snapshotKey));
    if (snapshot?.user?.userId && Array.isArray(snapshot.devices)) {
      user = snapshot.user;
      devices = snapshot.devices;
    }
  } catch { storage.put(snapshotKey,null); }
  if (fragment) history.replaceState(null, "", "/assist");
  if (user || isPublic()) render();
  const resumeIfVisible = () => {
    if (!document.hidden && root.isConnected && !busy && (user || !config || storage.read(snapshotKey))) void refresh();
  };
  document.addEventListener("visibilitychange", resumeIfVisible);
  window.addEventListener("online", resumeIfVisible);
  window.addEventListener("storage", e => {
    if (e.key === snapshotKey && !busy && (!e.newValue || !user)) void refresh();
  });
  setInterval(() => {
    if (isDevicePage() || !config) resumeIfVisible();
  }, 10000);
  refresh().then(() => {
    if (fragment) {
      void start({control:true, shareFragment:fragment});
      fragment = "";
    }
  });
})();
