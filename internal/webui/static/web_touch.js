"use strict";

// Only the hosted viewer installs these capture handlers. Mouse and pen input
// continue through the regular stage handlers.
window.createWebTouch = function({stage, state, screen, sendInput, remoteInputReady, remotePoint, releaseRemoteInputs, move}) {
  const contacts = new Map();
  const slop = 6, scrollStep = 27;
  let mode = "trackpad", gesture, held, holdTimer;
  const ready = () => remoteInputReady() && state.secure?.ready && screen.classList.contains("is-visible");
  const cursor = () => state.lastRemotePoint || {x:.5, y:.5};
  const clamp = n => Math.max(0, Math.min(1, n));
  const remember = point => { state.lastRemotePoint = state.lastTouchRemotePoint = point; };
  const capture = (target, id) => {
    try { target.setPointerCapture(id); return true; } catch { return false; }
  };
  const dropCapture = (target, id) => {
    if (target.hasPointerCapture(id)) target.releasePointerCapture(id);
  };

  // The common release path owns all pending motion and remote button ups.
  function reset() {
    clearTimeout(holdTimer);
    const ids = [...contacts.keys()], old = held;
    contacts.clear();
    held = gesture = null;
    state.activeTouchPointerID = null;
    for (const id of ids) dropCapture(stage, id);
    if (old) dropCapture(old.target, old.id);
  }

  function down(button, point) {
    if (state.remotePressedButtons.size || !sendInput({kind:"pointer_down", button, ...point})) return false;
    state.remotePressedButtons.add(button);
    remember(point);
    return true;
  }
  function up(button) {
    if (state.remotePressedButtons.delete(button)) sendInput({kind:"pointer_up", button, ...cursor()}, true);
  }
  function click(button) {
    const point = mode === "direct" ? gesture.start : cursor();
    if (down(button, point)) up(button);
  }

  function begin(event) {
    if (!ready() || (state.remotePressedButtons.size && !held && !gesture)) return;
    if (contacts.size >= 2 || (gesture && (gesture.dragging || gesture.multi || held))) {
      releaseRemoteInputs();
      return;
    }
    if (!capture(stage, event.pointerId)) return;
    contacts.set(event.pointerId, {x:event.clientX, y:event.clientY});
    clearTimeout(holdTimer);
    if (gesture) {
      // Once two fingers participate, lifting one may not turn the remaining
      // finger into a drag or a left click.
      gesture.multi = true;
      gesture.wheel = 0;
      return;
    }
    state.activeTouchPointerID = event.pointerId;
    gesture = {start:remotePoint(event), moved:false, canClick:!held};
    if (held) return;
    holdTimer = setTimeout(() => {
      if (!ready()) return releaseRemoteInputs();
      gesture.canClick = false;
      gesture.consumed = true;
      click(2);
    }, 500);
  }

  function drag(event, previous) {
    if (gesture.consumed || (gesture.multi && contacts.size !== 2)) return;
    const dx = event.clientX - previous.x, dy = event.clientY - previous.y;
    if (!dx && !dy) return;
    if (!gesture.moved && Math.hypot(dx, dy) <= slop) return;
    clearTimeout(holdTimer);
    gesture.moved = true;
    previous.x = event.clientX;
    previous.y = event.clientY;
    if (gesture.multi) {
      // Motion of either finger contributes half the distance of a paired swipe.
      gesture.wheel += dy / 2;
      const steps = Math.trunc(gesture.wheel / scrollStep);
      if (steps) {
        gesture.wheel %= scrollStep;
        sendInput({kind:"wheel", deltaX:0, deltaY:-120 * Math.max(-16, Math.min(16, steps))});
      }
      return;
    }
    let point;
    if (mode === "direct") {
      if (!gesture.dragging && !held) {
        if (!down(0, gesture.start)) return releaseRemoteInputs();
        gesture.dragging = true;
      }
      point = remotePoint(event);
    } else {
      // Scale relative travel against the fitted picture, excluding letterboxing.
      const rect = stage.getBoundingClientRect();
      const scale = Math.min(rect.width / screen.width, rect.height / screen.height);
      if (!Number.isFinite(scale) || scale <= 0) return;
      point = {x:clamp(cursor().x + dx / (screen.width * scale)), y:clamp(cursor().y + dy / (screen.height * scale))};
    }
    remember(point);
    move(point);
  }

  function touch(event) {
    if (event.pointerType !== "touch" || event.target.closest("button")) return;
    event.preventDefault();
    event.stopPropagation();
    if (event.type === "pointerdown") return begin(event);
    const previous = contacts.get(event.pointerId);
    if (!previous) return;
    if (event.type === "pointercancel" || event.type === "lostpointercapture" || !ready()) {
      releaseRemoteInputs();
      return;
    }
    drag(event, previous);
    if (event.type !== "pointerup" || !gesture) return;
    contacts.delete(event.pointerId);
    if (contacts.size) {
      state.activeTouchPointerID = contacts.keys().next().value;
      return;
    }
    clearTimeout(holdTimer);
    if (gesture.dragging) up(0);
    else if (gesture.canClick && !gesture.moved) click(gesture.multi ? 2 : 0);
    gesture = null;
    state.activeTouchPointerID = null;
  }
  for (const type of ["pointerdown","pointermove","pointerup","pointercancel","lostpointercapture"]) {
    stage.addEventListener(type, touch, {capture:true, passive:false});
  }

  // A second finger can move the pointer while a pad button stays captured.
  function button(event, code) {
    event.preventDefault();
    event.stopPropagation();
    if (event.type === "pointerdown") {
      if (!ready() || held || gesture?.multi || gesture?.dragging || ![0,2].includes(code)) return;
      if (!capture(event.currentTarget, event.pointerId) || !down(code, cursor())) return;
      held = {target:event.currentTarget, id:event.pointerId, code};
      clearTimeout(holdTimer);
      if (gesture) gesture.canClick = false;
    } else if (held?.id === event.pointerId && held.target === event.currentTarget) {
      if (event.type !== "pointerup" || !ready()) return releaseRemoteInputs();
      up(held.code);
      held = null;
    }
  }
  function setMode(next) {
    if (next === mode || !["trackpad","direct"].includes(next)) return;
    if (held || gesture) releaseRemoteInputs();
    mode = next;
  }
  return {setMode, reset, button};
};
