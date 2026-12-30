"use strict";

// The browser owns capture. A denied permission leaves normal, unlocked
// pointing and the on-screen shortcuts available.
window.createWebInput = function({state, elements, remotePoint, remoteInputReady, sendInput,
    releaseRemoteInputs, setMode, move, close, release}) {
  const {session, stage, screen} = elements;
  const $ = selector => session.querySelector(selector);
  const touch = window.createWebTouch({stage, screen, state, remotePoint, remoteInputReady,
    sendInput, releaseRemoteInputs, move});
  let wantPointer = false, captured = false, keyboard = false, generation = 0;
  let held, touchMode = "trackpad", watch = false;
  const touchKey = "openfield.web.touch";
  const allowed = () => state.sessionCapabilities.includes("control") && state.secure?.ready &&
    !document.hidden && screen.classList.contains("is-visible");
  const locked = () => document.pointerLockElement === stage;

  function unlockKeyboard() {
    if (!keyboard) return;
    keyboard = false;
    generation++;
    navigator.keyboard?.unlock?.();
  }

  async function captureKeyboard() {
    if (keyboard || document.fullscreenElement !== session || !navigator.keyboard?.lock ||
        document.activeElement !== stage || !allowed() || !remoteInputReady()) return;
    const attempt = ++generation;
    keyboard = true;
    try {
      await navigator.keyboard.lock();
      if (attempt !== generation && !keyboard) navigator.keyboard.unlock();
    } catch {
      if (attempt === generation) keyboard = false;
    }
  }

  function cancelRepeat() {
    if (held) clearTimeout(held.timer);
    held = null;
  }

  function reset() {
    touch.reset();
    cancelRepeat();
    unlockKeyboard();
    wantPointer = captured = false;
    if (locked()) document.exitPointerLock();
  }

  function lockError() {
    if (!wantPointer) return;
    wantPointer = false;
    const status = $("#ws-lock-error");
    if (status) status.hidden = false;
  }

  function requestPointer() {
    if (!allowed() || !remoteInputReady()) return;
    $("#ws-lock-error").hidden = true;
    wantPointer = true;
    try { Promise.resolve(stage.requestPointerLock()).catch(lockError); }
    catch { lockError(); }
  }

  document.addEventListener("pointerlockerror", lockError);
  document.addEventListener("pointerlockchange", () => {
    if (locked()) {
      if (!wantPointer || !allowed() || !remoteInputReady()) return document.exitPointerLock();
      captured = true;
      close();
      stage.focus();
      void captureKeyboard();
    } else if (captured) {
      wantPointer = captured = false;
      release();
    }
  });
  document.addEventListener("fullscreenchange", () => {
    if (document.fullscreenElement === session) {
      if (allowed() && remoteInputReady()) {
        stage.focus();
        void captureKeyboard();
      }
    } else releaseRemoteInputs();
  });
  stage.addEventListener("blur", releaseRemoteInputs);
  document.addEventListener("mousemove", event => {
    if (!captured || !locked() || !remoteInputReady()) return;
    const rect = stage.getBoundingClientRect();
    const scale = Math.min(rect.width / screen.width, rect.height / screen.height);
    if (!Number.isFinite(scale) || scale <= 0) return;
    const point = state.lastRemotePoint;
    const bound = value => Math.max(0, Math.min(1, value));
    move({x:bound(point.x + event.movementX / (screen.width * scale)),
      y:bound(point.y + event.movementY / (screen.height * scale))});
  });

  // Give each virtual key stroke a complete down/up pair. The host owns
  // physical key repeat. Never release a key the user is physically holding.
  function tap(code) {
    if (!allowed() || !remoteInputReady() || state.remotePressedKeys.has(code)) return false;
    if (!sendInput({kind:"key", code, key:code, down:true})) return false;
    sendInput({kind:"key", code, key:code, down:false}, true);
    return true;
  }

  function bindKey(button, code) {
    button.onpointerdown = e => {
      if (held || e.button !== 0 || !remoteInputReady()) return;
      e.preventDefault();
      try { button.setPointerCapture(e.pointerId); } catch { return; }
      const press = held = {id:e.pointerId, repeated:false};
      const repeat = () => {
        if (held !== press) return;
        press.repeated = true;
        if (tap(code)) press.timer = setTimeout(repeat, 50);
      };
      if (/^(Backspace|Delete|Arrow.+)$/.test(code)) press.timer = setTimeout(repeat, 350);
    };
    button.onpointerup = e => {
      if (held?.id !== e.pointerId) return;
      if (!held.repeated) tap(code);
      cancelRepeat();
    };
    button.onpointercancel = button.onlostpointercapture = e => {
      if (held?.id === e.pointerId) cancelRepeat();
    };
    button.onclick = event => { if (event.detail === 0) tap(code); };
  }

  elements.cloudKeyboardText.addEventListener("beforeinput", e => {
    if (e.inputType === "deleteContentBackward" && !e.isComposing && !e.target.value && tap("Backspace")) e.preventDefault();
  });

  const buttons = document.createElement("div");
  buttons.id = "ws-mouse";
  buttons.hidden = true;
  stage.after(buttons);
  function build(t) {
    watch = false;
    state.lastRemotePoint = {x:0.5, y:0.5};
    try { touchMode = localStorage.getItem(touchKey) === "direct" ? "direct" : "trackpad"; } catch {}
    touch.setMode(touchMode);
    $("#ws-input").innerHTML = `<h3>${t("键鼠","Control")}</h3>
      <button id="ws-mode"></button>
      <button id="ws-lock">${t("锁定鼠标","Lock pointer")}</button>
      <p hidden id="ws-lock-error" role="status">${t("无法锁定鼠标，仍可直接操作画面。","Pointer lock unavailable. Use the screen directly.")}</p>
      <label>${t("鼠标模式","Pointer mode")}<select id="ws-touch">
        <option value="trackpad">${t("触控板","Trackpad")}</option>
        <option value="direct">${t("触屏","Touchscreen")}</option>
      </select></label>`;
    $("#ws-touch").value = touchMode;
    $("#ws-touch").onchange = event => {
      releaseRemoteInputs();
      touchMode = event.target.value;
      touch.setMode(touchMode);
      try { localStorage.setItem(touchKey, touchMode); } catch {}
    };
    $("#ws-lock").hidden = typeof stage.requestPointerLock !== "function";
    $("#ws-lock").onclick = requestPointer;
    $("#ws-mode").onclick = () => {
      watch = state.mode === "control";
      setMode(watch ? "watch" : "control");
      close();
    };
    buttons.replaceChildren();
    for (const [button, label] of [[0,t("左键","Left click")],[2,t("右键","Right click")]]) {
      const key = document.createElement("button");
      key.textContent = label;
      for (const type of ["pointerdown","pointerup","pointercancel","lostpointercapture"]) {
        key.addEventListener(type, event => touch.button(event,button));
      }
      buttons.append(key);
    }
    const keys = $("#ws-keyboard");
    for (const [code,label] of [["Escape","Esc"],["Tab","Tab"],["Enter","↵"],["Backspace","⌫"],["Delete","⌦"],
      ["ArrowLeft","←"],["ArrowUp","↑"],["ArrowDown","↓"],["ArrowRight","→"]]) {
      const key = document.createElement("button");
      key.textContent = label;
      key.setAttribute("aria-label", code);
      bindKey(key, code);
      keys.append(key);
    }
  }

  function update(t) {
    const canControl = allowed();
    const active = canControl && remoteInputReady();
    $("#ws-input").hidden = !canControl;
    $("#ws-mode").textContent = state.mode === "control" ? t("仅观看","View only") : t("控制","Control");
    $("#ws-lock").disabled = !active;
    $("#ws-keyboard").disabled = !active;
    buttons.hidden = !active || touchMode !== "trackpad" || !(navigator.maxTouchPoints > 0);
    if (!active && (keyboard || captured || held)) reset();
  }

  return {build, update, reset, locked, captureKeyboard, watching:() => watch};
};
