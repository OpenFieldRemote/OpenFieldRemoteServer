// Public assistance invite page (/a/<ID>). Progressive enhancement only: the
// page works without this script.
(() => {
	"use strict";
	// Keep the server-rendered language link if this enhancement cannot load.
	// Change labels in place so a language switch never submits or resets input.
	const switcher = document.querySelector(".lang[data-locale]");
	if (switcher) import("/web_language.js").then(() => {
		const language = window.openFieldLanguage;
		const {t} = language;
		const requested = new URLSearchParams(location.search).get("lang");
		if (requested) language.set(requested, false);
		const picker = document.createElement("select");
		picker.className = "lang";
		const label = (selector, value) => {
			const element = document.querySelector(selector);
			if (element) element.textContent = value;
		};
		const number = selector => document.querySelector(selector)?.textContent.match(/[0-9]+/)?.[0];
		const minutes = number(".meta span:nth-child(2)");
		const attempts = document.getElementById("code-error")?.textContent.match(/(\d+) (?:attempts|次)/)?.[1];
		function translate() {
			document.documentElement.lang = language.locale();
			picker.innerHTML = language.options();
			picker.value = language.choice();
			picker.setAttribute("aria-label", t("语言","Language"));
			const title = t("远程协助","Remote assistance");
			document.title = title + " · " + t("开野远程","OpenFieldRemote");
			label(".chip", title);
			label("#title", t("有人邀请你远程协助","You're invited to help remotely"));
			label(".device-label", t("对方设备","Their device"));
			label(".hero .lead", t("用开野远程 App 打开邀请，对方同意后即可查看和控制对方的电脑。","Open this invitation in the app. You can view and control the computer after approval."));
			label("#open-app", t("在开野远程 App 中打开","Open in app"));
			label("#open-hint", t("没有反应？请安装应用，或直接在浏览器中协助。","Nothing happened? Install the app or assist in your browser."));
			const idLabel = document.querySelector(".meta span")?.firstChild;
			if (idLabel?.nodeType === Node.TEXT_NODE) idLabel.data = t("邀请编号","Invite ID") + " ";
			if (minutes) label(".meta span:nth-child(2)", t("约 {1} 分钟后失效","Expires in about {1} min",minutes));
			label("#browser-title", t("在浏览器中协助","Assist in your browser"));
			label(".panel .lead", t("输入对方告诉你的 6 位验证码。对方确认后开始。","Enter the six-digit code. The session starts after approval."));
			label("legend", t("6 位验证码","6-digit code"));
			document.querySelectorAll(".digits input").forEach((input, index) =>
				input.setAttribute("aria-label", t("第 {1} 位","Digit {1}",index+1)));
			label("#code-error", attempts ? t("验证码有误，还可尝试 {1} 次。","Incorrect code. {1} attempts left.",attempts)
				: t("请输入完整的 6 位数字验证码。","Enter all six digits."));
			const form = document.getElementById("code-form");
			if (form) {
				form.dataset.working = t("正在验证…","Checking…");
				label("#code-form button", t("在浏览器中协助","Assist in your browser"));
			}
			label(".state-offline h1", t("对方设备当前不在线","Device offline."));
			label(".state-offline .lead", t("请确认对方电脑已开机并打开了开野远程。","Check that the remote computer is on and running OpenFieldRemote."));
			label(".state-locked h1", t("验证码错误次数过多","Too many wrong codes"));
			label(".state-locked .lead", t("为了安全，这个邀请已作废。","For safety, this invitation has been cancelled."));
			label(".state-limited h1", t("尝试太频繁","Too many attempts"));
			label(".state-limited .lead", t("请过几分钟再试。","Wait a few minutes and try again."));
			label(".state-expired h1", t("这个邀请已失效","Invitation expired"));
			label(".state-expired .lead", t("邀请可能已过期、已被使用，或对方刷新了验证码。","The invitation may have expired, been used or been refreshed."));
			label(".state .lead + .lead", t("请对方刷新并发送新的链接和验证码。","Ask for a new link and code."));
			label(".state .btn", t("重新检查","Retry"));
			label("#install-title", t("还没有安装？","Need the app?"));
			label("#install-title + p", t("安装后回到此页面，点击“在开野远程 App 中打开”。","After installation, return to this page and open the invitation in the app."));
			label(".platform:first-child p", t("macOS 14 及以上，Apple 芯片。既能协助别人，也能被协助。","macOS 14 or later, Apple silicon. Give or receive help."));
			label(".platform:last-child h3", "Android");
			label(".platform:last-child p", t("Android 8 及以上。用手机协助别人。","Android 8 or later. Help others from your phone."));
			label(".install .note", t("安装包请向邀请你的人或这台服务器的管理员索取。","Ask the sender or server administrator for the installer."));
			const footer = document.querySelector("footer")?.lastChild;
			if (footer?.nodeType === Node.TEXT_NODE) footer.data = t("画面和操作端到端加密，服务器无法查看。","Screen and input are encrypted end to end.");
			// The server supports two languages without JS. Carry the browser
			// choice through a failed POST or a retry as well.
			const query = "?lang=" + language.choice();
			if (form) form.action = query;
			const retry = document.querySelector(".state .btn");
			if (retry) retry.href = query;
		}
		translate();
		switcher.replaceWith(picker);
		picker.onchange = () => {
			language.set(picker.value);
			translate();
		};
	}).catch(() => {}); // The original link and form work without JS.

	// "Open in app": if the page is still visible after a moment, the app is
	// probably not installed; show the hint.
	const open = document.getElementById("open-app");
	const hint = document.getElementById("open-hint");
	if (open && hint) {
		open.addEventListener("click", () => {
			setTimeout(() => {
				if (document.visibilityState === "visible") hint.hidden = false;
			}, 1600);
		});
	}

	// Six digit boxes: digits only, auto-advance, backspace goes back, arrows
	// move, paste fills all boxes, and a complete code submits.
	const form = document.getElementById("code-form");
	if (!form) return;
	const boxes = Array.from(form.querySelectorAll('input[name="d"]'));
	const button = form.querySelector('button[type="submit"]');
	let submitting = false;
	const complete = () => boxes.every(box => /^[0-9]$/.test(box.value));
	const submit = () => {
		if (submitting || !complete()) return;
		submitting = true;
		button.disabled = true;
		button.textContent = form.dataset.working || button.textContent;
		form.submit();
	};
	const fill = (start, text) => {
		const digits = text.replace(/\D/g, "").slice(0, boxes.length - start).split("");
		digits.forEach((digit, offset) => { boxes[start + offset].value = digit; });
		const next = Math.min(start + digits.length, boxes.length - 1);
		boxes[next].focus();
		boxes[next].select();
		submit();
	};
	boxes.forEach((box, index) => {
		box.addEventListener("input", () => {
			const value = box.value;
			if (value.length > 1) { box.value = ""; fill(index, value); return; }
			if (!/^[0-9]$/.test(value)) { box.value = ""; return; }
			box.removeAttribute("aria-invalid");
			if (index < boxes.length - 1) boxes[index + 1].focus();
			submit();
		});
		box.addEventListener("keydown", event => {
			if (event.key === "Backspace" && box.value === "" && index > 0) {
				boxes[index - 1].value = "";
				boxes[index - 1].focus();
				event.preventDefault();
			} else if (event.key === "ArrowLeft" && index > 0) {
				boxes[index - 1].focus();
				event.preventDefault();
			} else if (event.key === "ArrowRight" && index < boxes.length - 1) {
				boxes[index + 1].focus();
				event.preventDefault();
			}
		});
		box.addEventListener("focus", () => box.select());
		box.addEventListener("paste", event => {
			const text = (event.clipboardData || window.clipboardData)?.getData("text") || "";
			if (!/\d/.test(text)) return;
			event.preventDefault();
			fill(index, text);
		});
	});
	form.addEventListener("submit", event => {
		if (!complete()) {
			event.preventDefault();
			const empty = boxes.find(box => !/^[0-9]$/.test(box.value));
			if (empty) empty.focus();
		}
	});
	// After a wrong code, start over from the first box.
	if (document.getElementById("code-error")) {
		boxes.forEach(box => { box.value = ""; });
		boxes[0].focus();
	}
})();
