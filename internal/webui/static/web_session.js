"use strict";
// Browsers may freeze timers while hidden. Check the same deadline again
// before asking the host for a fresh frame on return.
window.createWebBackground = function(disconnect) {
  let timer, deadline;
  function clear() {
    clearTimeout(timer);
    deadline = null;
  }
  function expire() {
    if (deadline === null || Date.now() < deadline) return;
    clear();
    disconnect(true);
  }
  function visibility() {
    if (document.hidden) {
      const minutes = window.webBackgroundMinutes();
      if (minutes < 0 || deadline != null) return;
      deadline = Date.now() + minutes * 60000;
      if (minutes > 0) timer = setTimeout(expire, minutes * 60000);
      else expire();
    } else {
      expire();
      clear();
    }
  }
  clear();
  return {clear, visibility};
};

// W06 and W07. The viewer owns permissions, stream settings and all remote
// input. Attach its controls here so a grant update takes effect immediately.
window.createWebSession = function({state, elements, activeRTT, formatRTT, disconnect, releaseRemoteInputs, setMode, remotePoint, remoteInputReady, sendInput, queuePointerMove}) {
  const {session, stage, screen, streamPreference, streamFrameRate, displaySelect} = elements;
  const $ = selector => session.querySelector(selector);
  const hintKey = "openfield.web.inputHintSeen";
  const background = window.createWebBackground(disconnect);
  let t, ended, timer, error, ready, userEnded, wrongCode;
  let sample, lastPath, problem, dotUntil, hadDirect, restored;
  session.classList.add("web-session");
  const bar = document.createElement("div");
  const panel = document.createElement("aside");
  const hint = document.createElement("div");
  const tip = document.createElement("aside");
  bar.className = "ws-bar";
  panel.id = "ws-panel";
  panel.hidden = true;
  hint.id = "ws-hint";
  tip.id = "ws-tip";
  tip.hidden = true;
  session.prepend(bar);
  $(".session-body").append(panel);
  stage.after(hint, tip);
  const move = (parent, element) => $(parent).append(element);
  const close = () => {
    panel.hidden = true;
    $("#ws-toggle").setAttribute("aria-expanded","false");
  };
  const show = (view = "details") => {
    releaseRemoteInputs();
    panel.hidden = false;
    panel.dataset.view = view;
    panel.scrollTop = 0;
    $("#ws-toggle").setAttribute("aria-expanded","true");
    $("#ws-title").textContent = view === "details" ? t("会话","Session")
      : view === "keys" ? t("组合键","Shortcuts") : view === "files" ? t("files") : t("剪贴板","Clipboard");
    $("#ws-close").focus();
  };

  function build() {
    bar.innerHTML = `<div id="ws-device"></div>
      <div class="ws-tools">
        <button id="ws-quality">${t("画质","Quality")}</button>
        <button id="ws-full">${t("全屏","Full screen")}</button>
        <button id="ws-keys" hidden>${t("组合键","Shortcuts")}</button>
        <button id="ws-clipboard" hidden>${t("剪贴板","Clipboard")}</button>
        <button id="ws-files" hidden aria-controls="ws-panel">${t("files")}</button>
      </div>
      <button id="ws-route" aria-controls="ws-panel">
        <span id="ws-route-name"></span><span id="ws-rates"></span>
      </button>
      <button id="ws-toggle" aria-controls="ws-panel" aria-expanded="false" aria-label="${t("会话面板","Session panel")}">☰</button>
      <button id="ws-stop">${t("断开","Disconnect")}</button>`;
    // Keep references when replacing the content for a subsequent session.
    const shortcuts = elements.keyChordCard;
    const keyboard = document.getElementById("cloud-keyboard-card");
    const clipboard = document.getElementById("clipboard-card");
    panel.innerHTML = `<header><strong id="ws-title"></strong><button id="ws-close" aria-label="${t("关闭","Close")}">×</button></header>
      <div id="ws-details">
        <h3>${t("画面","Picture")}</h3>
        <label id="ws-picture">${t("画质","Quality")}</label>
        <label id="ws-fps">${t("帧率上限","FPS cap")}</label>
        <label id="ws-display">${t("显示器","Display")}</label>
        <p id="ws-stream"></p>
        <h3>${t("网络","Network")}</h3>
        <strong id="ws-path"></strong>
        <p id="ws-reason"></p>
        <h3>${t("本次权限","Permissions")}</h3>
        <div id="ws-permissions"></div><div id="ws-input" hidden></div>
        <h3>${t("端到端加密","End-to-end encryption")}</h3>
        <p>${t("会话指纹","Session fingerprint")}</p>
        <code id="ws-fingerprint"></code>
      </div><div id="ws-chords"><fieldset id="ws-keyboard"></fieldset></div><div id="ws-text"></div>
      <div id="ws-files-content"><p id="ws-file-route" role="status"></p></div>`;
    input.build(t);
    move("#ws-device", elements.sessionName);
    move("#ws-picture", streamPreference);
    move("#ws-fps", streamFrameRate);
    move("#ws-display", displaySelect);
    move("#ws-chords", shortcuts);
    move("#ws-chords", keyboard);
    move("#ws-text", clipboard);
    move("#ws-files-content", elements.filesCard);
    window.localizeWebFiles(t, elements.filesCard);
    elements.directoryUpload.hidden = !(typeof window.showDirectoryPicker === "function" &&
      typeof window.OpenFieldDirectorySnapshot?.buildDirectorySnapshot === "function");
    elements.fileUpload.hidden = false;
    for (const option of streamPreference.options) {
      option.textContent = ({host:t("自动","Auto"), smooth:t("流畅","Smooth"), clarity:t("高清","HD")})[option.value];
    }
    for (const option of streamFrameRate.options) option.textContent = Number(option.value) ? option.value + " FPS" : t("自动","Auto");
    for (const [id,zh,en] of [
      ["#key-chord-card strong","组合键","Shortcuts"], ["#cloud-keyboard-card strong","文字输入","Type text"],
      ["#cloud-keyboard-send","输入到远端","Send text"],["#cloud-keyboard-clear","清空","Clear"],
      ["#clipboard-card strong","文本剪贴板","Text clipboard"], ["#clipboard-read","读取远端","Read remote"],
      ["#clipboard-write","发送远端","Send to remote"],["#clipboard-paste-local","粘贴本机","Paste local"],
      ["#clipboard-copy-local","复制本机","Copy local"]
    ]) $(id).textContent = t(zh,en);
    $("#clipboard-text").placeholder = t("最多 32 KiB","Up to 32 KiB");
    $("#cloud-keyboard-text").placeholder = t("输入要发送的文字","Text to send");
    tip.innerHTML = `<strong>${t("点击画面开始控制","Click the screen to control")}</strong>
      <p>${t("键鼠会发送到对方电脑。按 Esc 释放键鼠，长按 Esc 退出全屏。","Mouse and keyboard input goes to the other computer. Press Esc to release, hold Esc to exit full screen.")}</p>
      <button>${t("知道了","Got it")}</button>`;
    tip.querySelector("button").onclick = () => {
      tip.hidden = true;
      try { localStorage.setItem(hintKey,"1"); } catch {}
    };
    $("#ws-keys").onclick = () => show("keys");
    $("#ws-clipboard").onclick = () => show("clipboard");
    $("#ws-files").onclick = () => {
      if (!state.sessionCapabilities.includes("files")) return;
      show("files");
      if (!elements.filesRefresh.disabled) elements.filesRefresh.click();
    };
    $("#ws-route").onclick = $("#ws-quality").onclick = () => show();
    $("#ws-toggle").onclick = () => panel.hidden ? show() : close();
    $("#ws-close").onclick = close;
    $("#ws-stop").onclick = () => disconnect(true);
    $("#ws-full").hidden = !document.fullscreenEnabled;
    $("#ws-full").onclick = () => elements.fullscreenButton.click();
    panel.onpointerdown = event => { if (!event.target.closest("#ws-keyboard")) releaseRemoteInputs(); };
    $("#screen-loading-title").textContent = t("正在连接…","Connecting…");
    $("#screen-loading-detail").textContent = "";
  }

  // The first pointer action after release explicitly re-enters control.
  stage.addEventListener("pointerdown", event => {
    if (input.watching() || !ready || !state.sessionCapabilities.includes("control") || elements.touchTools.contains(event.target)) return;
    if (state.mode !== "control") setMode("control");
    if (!tip.hidden) tip.querySelector("button").click();
    stage.focus();
    void input.captureKeyboard();
  }, true);

  function release() {
    if (!panel.hidden) close();
    releaseRemoteInputs();
    if (state.mode === "control") setMode("watch");
    stage.blur();
    if (ended) update();
  }

  const input = state.webInput = window.createWebInput({state, elements, remoteInputReady, remotePoint,
    sendInput, setMode, move:queuePointerMove, releaseRemoteInputs, release, close});

  // Count only presented frames. Use elapsed time because background tabs can
  // run timers late. Never blend measurements across routes or resume gaps.
  function measureStream(now, path) {
    const {displayedFrames, bytesReceived} = state.diagnostics;
    if (!ready || document.hidden || state.screenDemandState?.blocked) {
      sample = null;
      return "";
    }
    const elapsed = sample ? now - sample.at : 0;
    if (!sample || sample.path !== path || elapsed > 2500 ||
        displayedFrames < sample.frames || bytesReceived < sample.bytes) {
      sample = {path, at:now, frames:displayedFrames, bytes:bytesReceived, rates:""};
    } else if (elapsed >= 1000) {
      const fps = Math.round((displayedFrames - sample.frames) * 1000 / elapsed);
      const kbps = (bytesReceived - sample.bytes) * 8 / elapsed;
      const rate = kbps >= 1000 ? (kbps / 1000).toFixed(1) + " Mbps" : Math.round(kbps) + " kbps";
      sample = {path, at:now, frames:displayedFrames, bytes:bytesReceived, rates:fps + " FPS · " + rate};
    }
    return sample.rates;
  }

  // WebSocket relays meter file records separately. The built-in TURN
  // service instead applies the screen ceiling to the whole opaque stream.
  function fileRoute(path) {
    if (path === "pending") return t("filesConnecting");
    const channel = state.transportMode === "webrtc" && state.rtcFiles?.readyState === "open";
    if (channel && path === "direct") return t("filesDirect");
    if (channel && path === "unknown") return "WebRTC";
    if (!channel && (state.secure?.transportPolicy === "p2p_only" || state.secure?.webTransportAccepted)) return t("filesConnecting");
    const turn = channel && path === "turn";
    const fallback = turn ? t("TURN 中转","TURN relay") : t("加密中转","Encrypted relay");
    const limits = state.relayLimits;
    if (!limits || typeof limits !== "object" || Array.isArray(limits)) return fallback;
    // Zero is omitted on the wire. Older servers omit relayLimits entirely.
    const value = limits[turn ? "screenBitsPerSecond" : "fileBytesPerSecond"];
    const cap = value === undefined ? 0 : value;
    if (!Number.isSafeInteger(cap) || cap < 0) return fallback;
    let label;
    if (!cap) label = turn ? fallback : t("filesNoLimit");
    else if (turn) label = t("filesTurn") + " " + (cap >= 1e6 ? +(cap / 1e6).toFixed(2) + " Mbps" : Math.round(cap / 1000) + " kbps");
    else label = t("filesRelay") + " " + (cap >= 1048576 ? +(cap / 1048576).toFixed(2) + " MiB/s"
      : cap >= 1024 ? +(cap / 1024).toFixed(2) + " KiB/s" : cap + " B/s");
    return limits.quotaExceeded === true ? label + " · " + t("filesQuota") : label;
  }

  function updateNetwork() {
    const now = performance.now();
    const {secure, diagnostics} = state;
    const rtc = state.transportMode === "webrtc";
    const path = !secure?.ready ? "pending" : rtc
      ? diagnostics.path.includes("点对点") ? "direct" : diagnostics.path.includes("TURN") ? "turn" : "unknown"
      : secure.transportPolicy === "p2p_only" ? "pending" : "relay";
    const rtt = path === "pending" ? null : activeRTT();
    const bad = rtt > 250 || state.rtcRestarting || state.rtcRestartPreparing || path === "unknown" || path === "pending";
    if (ready && (lastPath !== path || (bad && !problem))) dotUntil = now + 3000;
    if (ready && path !== lastPath) {
      restored = path === "direct" && hadDirect;
      hadDirect ||= path === "direct";
      lastPath = path;
    }
    problem = bad;
    const label = path === "direct" ? t("直连","Direct") : path === "turn" ? t("TURN 中转","TURN relay")
      : path === "relay" ? t("加密中转","Encrypted relay") : path === "unknown" ? "WebRTC" : t("连接中","Connecting");
    const badge = $("#ws-route");
    badge.classList.toggle("direct", path === "direct");
    badge.classList.toggle("warn", !!bad);
    badge.classList.toggle("flash", ready && now < dotUntil);
    $("#ws-route-name").textContent = $("#ws-path").textContent = label + (Number.isFinite(rtt) ? " · " + formatRTT(rtt) : "");
    const rates = measureStream(now, path);
    $("#ws-rates").textContent = rates;
    if (state.sessionCapabilities.includes("files")) {
      const route = $("#ws-file-route"), text = fileRoute(path);
      if (route.textContent !== text) route.textContent = text;
    }
    const codec = ({"hevc-annexb":"HEVC", "h264-annexb":"H.264", jpeg:"JPEG"})[secure?.screenCodec];
    const transport = secure?.rtpSelected && rtc && codec === "H.264" ? "RTP" : "";
    $("#ws-stream").textContent = ready ? [elements.statResolution.textContent, codec, transport, rates].filter(Boolean).join(" · ") : "—";
    const reason = path === "direct" && restored ? t("直连已恢复，已自动切回。","Direct connection restored and switched back automatically.")
      : path === "direct" ? t("两台设备已建立加密直连。","Your devices are connected directly with encryption.")
      : path === "turn" ? t("直连未打通，当前经 TURN 加密转发。","Direct unavailable. Using an encrypted TURN relay.")
      : path !== "relay" ? t("正在确认网络路径。","Checking network path.")
      : secure.transportPolicy === "relay_only" ? t("被控端要求使用加密中转。","The host requires an encrypted relay.")
      : hadDirect || (secure.transportPolicyReceived && diagnostics.fallbackReason && !state.rtc)
        ? t("直连暂不可用，已自动切换到加密中转。","Direct is unavailable. Switched to the encrypted relay.")
        : t("尝试建立直连期间，使用加密中转。","Using the encrypted relay while checking direct connectivity.");
    $("#ws-reason").textContent = reason + (secure?.ready ? t("服务器看不到画面。"," The server cannot see the screen.") : "");
  }

  function update() {
    const capabilities = state.sessionCapabilities;
    const controlling = capabilities.includes("control");
    if (!ready && state.secure?.ready && screen.classList.contains("is-visible")) {
      ready = true;
      if (controlling) {
        // Don't capture keys until the local user clicks the remote screen.
        stage.blur();
        try { tip.hidden = !!localStorage.getItem(hintKey); } catch { tip.hidden = false; }
      }
    }
    const waiting = state.shareMode && !state.sessionID && elements.sessionStatus.textContent.includes("等待被控端确认");
    if (!ready) {
      $("#screen-loading-title").textContent = waiting ? t("等待对方允许","Waiting for approval") : t("正在连接…","Connecting…");
      $("#screen-loading-detail").textContent = state.secure?.ready ? t("已加密，等待首帧","Encrypted. Waiting for the first frame.") : "";
    }
    tip.hidden = tip.hidden || !controlling;
    hint.hidden = !ready || !tip.hidden;
    hint.textContent = !controlling || input.watching() ? t("仅观看","View only") : state.remoteInputPaused ? t("对方已暂停输入","Input paused")
      : document.activeElement === stage && state.mode === "control" ? t("按 Esc 释放键鼠","Esc to release") : t("点击画面开始控制","Click to control");
    $("#ws-full").textContent = document.fullscreenElement ? t("退出全屏","Exit full screen") : t("全屏","Full screen");
    $("#ws-keys").hidden = !controlling;
    $("#ws-clipboard").hidden = !capabilities.includes("clipboard");
    $("#ws-files").hidden = !capabilities.includes("files");
    if ((!controlling && panel.dataset.view === "keys") || (!capabilities.includes("clipboard") && panel.dataset.view === "clipboard") ||
        (!capabilities.includes("files") && panel.dataset.view === "files")) close();
    $("#ws-quality").textContent = t("画质","Quality") + " " + (streamPreference.selectedOptions[0]?.textContent || "");
    input.update(t);
    updateNetwork();
    $("#ws-display").hidden = !displaySelect.options.length;
    displaySelect.disabled = displaySelect.disabled || displaySelect.options.length < 2;
    $("#ws-fingerprint").textContent = state.secure?.ready ? state.secure.sessionFingerprint : "—";
    $("#ws-permissions").textContent = [
      capabilities.includes("screen") && t("观看","View"), controlling && t("键鼠","Control"),
      capabilities.includes("clipboard") && t("剪贴板","Clipboard"), capabilities.includes("files") && t("files")
    ].filter(Boolean).join(" · ");
  }

  function finish(local) {
    if (!ended) return;
    const notify = ended;
    ended = null;
    background.clear();
    input.reset();
    $("#ws-mouse").hidden = true;
    clearInterval(timer);
    if (document.fullscreenElement === session) void document.exitFullscreen().catch(() => {});
    const summary = ready ? elements.statDuration.textContent + " · " + t("已接收 ","Received ") +
      (state.diagnostics.bytesReceived / 1048576).toFixed(2) + " MiB" : "";
    const wallpaper = !state.shareMode && state.secure?.wallpaper;
    userEnded = local;
    // A rejection can be reported synchronously just after teardown.
    queueMicrotask(() => {
      const title = userEnded ? t("已断开","Disconnected")
        : ready ? t("对方已结束连接","The remote session ended")
        : error || t("未能建立连接，请检查设备和授权。","Connection failed. Check the device and access.");
      notify({title, summary, wallpaper, wrongCode});
    });
  }

  return {
    begin(translate, onEnd) {
      t = translate;
      ended = onEnd;
      ready = false;
      sample = lastPath = null;
      dotUntil = 0;
      problem = hadDirect = restored = false;
      error = "";
      wrongCode = false;
    },
    open() {
      build();
      close();
      tip.hidden = true;
      update();
      timer = setInterval(update, 350);
      background.visibility();
    },
    visibility() { if (ended && state.socket) background.visibility(); },
    release,
    failure(f) {
      wrongCode = f.code === "invalid_code";
      error = ({
        invalid_code:t("协助码不正确，请向对方核对。", "Incorrect access code. Check with the host."),
        rate_limited:t("尝试过多，请稍后再试。","Too many attempts. Try again later.")
      })[f.code] || t(f.title, "Connection failed") + " · " + f.code;
    },
    finish
  };
};

// Schedule before encrypting so the wire sequence remains monotonic.
// A new scheduler is created for each verified session.
window.createViewerScheduler = function(current) {
  const pending = [];
  let sending = false;
  // Match relay.sessionBudget. Reserve the three extra startup sends
  // for the decoder offer and authenticated path negotiation.
  let nextSlot = 0, burst = 3, wake;
  const early = new Set(["screen_codec", "transport_policy_request", "web_transport_request",
    "webrtc_sdp_commitment", "webrtc_sdp_verified"]);
  const priority = type => {
    if (["transport_policy_request", "web_transport_request", "webrtc_sdp_commitment", "webrtc_sdp_verified"].includes(type)) return 0;
    if (["screen_display", "screen_quality", "screen_demand"].includes(type)) return 1;
    if (type === "screen_pipeline_subscribe") return 3;
    return 2;
  };
  const drain = async () => {
    while (pending.length && current()) {
      pending.sort((a,b) => a.priority - b.priority);
      const delay = nextSlot - performance.now();
      let index = 0;
      if (delay > 0) {
        index = burst > 0 ? pending.findIndex(item => early.has(item.type)) : -1;
        if (index < 0) {
          await new Promise(resolve => {
            const timer = setTimeout(resolve, delay);
            wake = () => { clearTimeout(timer); resolve(); };
          });
          wake = null;
          continue;
        }
        burst--;
      }
      const [item] = pending.splice(index, 1);
      early.delete(item.type);
      try {
        await item.send();
        nextSlot = performance.now() + 1100;
        item.resolve();
      } catch (error) { item.reject(error); }
    }
    sending = false;
    for (const item of pending.splice(0)) item.reject(new Error("Session ended"));
  };
  return (payload, send) => new Promise((resolve,reject) => {
    if (payload.type === "screen_demand") {
      const previous = pending.findIndex(item => item.type === payload.type);
      if (previous >= 0) pending.splice(previous, 1)[0].reject(new Error("Demand changed"));
    }
    // A user quality change supersedes an unsent wallpaper request. Keep
    // the opt-in with the new limits so stale defaults cannot override them.
    const pictureOnly = payload.type === "screen_quality" && payload.wallpaper;
    if (payload.type === "screen_quality" && !pictureOnly) {
      const previous = pending.findIndex(item => item.pictureOnly);
      if (previous >= 0) {
        pending.splice(previous, 1)[0].reject(new Error("Quality changed"));
        Object.assign(payload, {wallpaper:true, nativeFps:60, nativeKbps:payload.bandwidthPreferenceKbps});
      }
    }
    if (pending.length >= 16) return reject(new Error("Session request queue full"));
    pending.push({type:payload.type, priority:pictureOnly ? 3 : priority(payload.type), pictureOnly, send, resolve, reject});
    if (burst && early.has(payload.type)) wake?.();
    if (!sending) {
      sending = true;
      queueMicrotask(drain);
    }
  });
};
