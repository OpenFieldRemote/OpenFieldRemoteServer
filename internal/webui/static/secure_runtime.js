(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	else root.OpenFieldSecureRuntime = Object.freeze(api);
}(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const readyCode = "OF-VIEWER-RUNTIME-READY";
	const checkingCode = "OF-VIEWER-RUNTIME-CHECKING";
	const issues = Object.freeze({
		insecure_context: Object.freeze({
			reason: "insecure_context", code: "OF-VIEWER-RUNTIME-001", title: "当前页面不是安全上下文",
			detail: "远程连接只在 HTTPS 或受支持的本机安全来源中启用；不会在不安全来源中读取协助码或创建身份密钥。",
			actionLabel: "重新检查环境",
		}),
		webcrypto_unavailable: Object.freeze({
			reason: "webcrypto_unavailable", code: "OF-VIEWER-RUNTIME-002", title: "浏览器缺少安全加密运行环境",
			detail: "当前页面没有可用的 WebCrypto；OpenField 不会读取协助码，也不会用明文、可导出私钥或弱加密继续连接。请使用支持 WebCrypto 的安全浏览器。",
			actionLabel: "重新检查环境",
		}),
		cryptography_probe_failed: Object.freeze({
			reason: "cryptography_probe_failed", code: "OF-VIEWER-RUNTIME-003", title: "浏览器加密能力不完整",
			detail: "端到端会话所需的 Ed25519、P-256、HKDF、SHA-256 或 AES-GCM 自检未通过；不会创建网络连接。请更新浏览器或检查企业安全策略。",
			actionLabel: "重新检查环境",
		}),
		secure_storage_unavailable: Object.freeze({
			reason: "secure_storage_unavailable", code: "OF-VIEWER-RUNTIME-004", title: "浏览器缺少控制身份存储",
			detail: "当前页面没有可用的 IndexedDB，无法保存不可导出的控制设备私钥；不会改用 localStorage、Cookie 或明文文件。请允许此站点使用本地存储。",
			actionLabel: "允许存储后重试",
		}),
		secure_storage_probe_failed: Object.freeze({
			reason: "secure_storage_probe_failed", code: "OF-VIEWER-RUNTIME-005", title: "控制身份存储自检失败",
			detail: "浏览器未能写入并读回临时不可导出私钥；测试库会被删除，协助码尚未读取，也没有发起连接。请检查隐私模式、站点存储或企业策略。",
			actionLabel: "检查存储后重试",
		}),
	});
	const subtleMethods = Object.freeze(["decrypt", "deriveBits", "digest", "encrypt", "exportKey", "generateKey", "importKey", "sign", "verify"]);
	const probeMessage = new TextEncoder().encode("openfield-secure-runtime-probe-v1");

	function runtimeIssue(reason) {
		return issues[reason] || issues.cryptography_probe_failed;
	}

	function validReport(report) {
		return Boolean(report && typeof report.secureContext === "boolean" && ["ready", "unavailable", "failed"].includes(report.cryptography) &&
			["ready", "unavailable", "failed"].includes(report.persistentKeyStorage) &&
			(report.issue === null || Object.values(issues).includes(report.issue)));
	}

	function connectionReadiness(report, requirePersistentStorage = true) {
		if (!validReport(report)) return runtimeIssue("cryptography_probe_failed");
		if (!report.secureContext) return runtimeIssue("insecure_context");
		if (report.cryptography === "unavailable") return runtimeIssue("webcrypto_unavailable");
		if (report.cryptography !== "ready") return runtimeIssue("cryptography_probe_failed");
		if (!requirePersistentStorage) return null;
		if (report.persistentKeyStorage === "unavailable") return runtimeIssue("secure_storage_unavailable");
		if (report.persistentKeyStorage !== "ready") return runtimeIssue("secure_storage_probe_failed");
		return null;
	}

	function boundedTimeout(rootValue, promise, timeoutMs) {
		const setTimer = typeof rootValue.setTimeout === "function" ? rootValue.setTimeout.bind(rootValue) : setTimeout;
		const clearTimer = typeof rootValue.clearTimeout === "function" ? rootValue.clearTimeout.bind(rootValue) : clearTimeout;
		let timer = 0;
		return Promise.race([
			promise,
			new Promise((resolve, reject) => { timer = setTimer(() => reject(new Error("secure runtime probe timeout")), timeoutMs); }),
		]).finally(() => clearTimer(timer));
	}

	async function probeCryptography(cryptoAPI) {
		const subtle = cryptoAPI.subtle;
		const ed25519 = await subtle.generateKey("Ed25519", false, ["sign", "verify"]);
		const publicRaw = new Uint8Array(await subtle.exportKey("raw", ed25519.publicKey));
		if (publicRaw.length !== 32 || ed25519.privateKey.extractable !== false) throw new Error("invalid Ed25519 key");
		const importedPublic = await subtle.importKey("raw", publicRaw, "Ed25519", false, ["verify"]);
		const signature = new Uint8Array(await subtle.sign("Ed25519", ed25519.privateKey, probeMessage));
		if (!await subtle.verify("Ed25519", importedPublic, signature, probeMessage)) throw new Error("Ed25519 verification failed");

		const localECDH = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
		const remoteECDH = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
		const remoteRaw = await subtle.exportKey("raw", remoteECDH.publicKey);
		const remotePublic = await subtle.importKey("raw", remoteRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);
		const shared = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: remotePublic }, localECDH.privateKey, 256));
		if (shared.length !== 32) throw new Error("invalid ECDH output");
		const digest = new Uint8Array(await subtle.digest("SHA-256", probeMessage));
		const hkdfKey = await subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
		const keyBytes = new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: digest, info: probeMessage }, hkdfKey, 256));
		const aesKey = await subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt", "decrypt"]);
		const iv = new Uint8Array(12);
		cryptoAPI.getRandomValues(iv);
		const ciphertext = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: probeMessage }, aesKey, probeMessage);
		const plaintext = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv, additionalData: probeMessage }, aesKey, ciphertext));
		if (plaintext.length !== probeMessage.length || plaintext.some((byte, index) => byte !== probeMessage[index])) throw new Error("AES-GCM verification failed");
		return ed25519;
	}

	function requestResult(request, errorMessage) {
		return new Promise((resolve, reject) => {
			request.addEventListener("success", () => resolve(request.result));
			request.addEventListener("error", () => reject(request.error || new Error(errorMessage)));
		});
	}

	function transactionComplete(transaction, errorMessage) {
		return new Promise((resolve, reject) => {
			transaction.addEventListener("complete", resolve);
			transaction.addEventListener("abort", () => reject(transaction.error || new Error(errorMessage)));
			transaction.addEventListener("error", () => reject(transaction.error || new Error(errorMessage)));
		});
	}

	async function deleteProbeDatabase(indexedDatabase, name) {
		try {
			const request = indexedDatabase.deleteDatabase(name);
			await new Promise(resolve => {
				request.addEventListener("success", resolve);
				request.addEventListener("error", resolve);
				request.addEventListener("blocked", resolve);
			});
		} catch {}
	}

	async function probePersistentKeyStorage(cryptoAPI, indexedDatabase, keyPair) {
		const random = new Uint8Array(12);
		cryptoAPI.getRandomValues(random);
		const suffix = [...random].map(value => value.toString(16).padStart(2, "0")).join("");
		const name = `openfield-secure-runtime-probe-${suffix}`;
		let database = null;
		try {
			const open = indexedDatabase.open(name, 1);
			open.addEventListener("upgradeneeded", () => {
				if (!open.result.objectStoreNames.contains("keys")) open.result.createObjectStore("keys", { keyPath: "slot" });
			});
			database = await requestResult(open, "probe database open failed");
			const write = database.transaction("keys", "readwrite");
			write.objectStore("keys").put({ slot: "ephemeral", privateKey: keyPair.privateKey, publicKey: keyPair.publicKey });
			await transactionComplete(write, "probe database write failed");
			const read = database.transaction("keys", "readonly");
			const result = await requestResult(read.objectStore("keys").get("ephemeral"), "probe database read failed");
			await transactionComplete(read, "probe database read transaction failed");
			if (!result || result.slot !== "ephemeral" || result.privateKey?.type !== "private" || result.privateKey?.extractable !== false ||
				result.privateKey?.algorithm?.name !== "Ed25519" || result.publicKey?.type !== "public") throw new Error("stored CryptoKey did not round-trip");
		} finally {
			try { database?.close(); } catch {}
			await deleteProbeDatabase(indexedDatabase, name);
		}
	}

	async function checkViewerRuntime(rootValue = globalThis, timeoutMs = 5000) {
		if (!rootValue || rootValue.isSecureContext !== true) return Object.freeze({
			secureContext: false, cryptography: "unavailable", persistentKeyStorage: "unavailable", issue: runtimeIssue("insecure_context"),
		});
		let cryptoAPI = null, indexedDatabase = null, storageAccessFailed = false;
		try { cryptoAPI = rootValue.crypto; } catch {}
		try { indexedDatabase = rootValue.indexedDB; } catch { storageAccessFailed = true; }
		if (!cryptoAPI?.subtle || typeof cryptoAPI.getRandomValues !== "function" ||
			subtleMethods.some(method => typeof cryptoAPI.subtle[method] !== "function")) return Object.freeze({
			secureContext: true, cryptography: "unavailable", persistentKeyStorage: storageAccessFailed ? "failed" : (indexedDatabase ? "failed" : "unavailable"), issue: runtimeIssue("webcrypto_unavailable"),
		});
		let keyPair;
		try {
			keyPair = await boundedTimeout(rootValue, probeCryptography(cryptoAPI), timeoutMs);
		} catch {
			return Object.freeze({ secureContext: true, cryptography: "failed", persistentKeyStorage: storageAccessFailed || indexedDatabase ? "failed" : "unavailable", issue: runtimeIssue("cryptography_probe_failed") });
		}
		if (storageAccessFailed) return Object.freeze({
			secureContext: true, cryptography: "ready", persistentKeyStorage: "failed", issue: runtimeIssue("secure_storage_probe_failed"),
		});
		if (!indexedDatabase || typeof indexedDatabase.open !== "function" || typeof indexedDatabase.deleteDatabase !== "function") return Object.freeze({
			secureContext: true, cryptography: "ready", persistentKeyStorage: "unavailable", issue: runtimeIssue("secure_storage_unavailable"),
		});
		const storageProbe = probePersistentKeyStorage(cryptoAPI, indexedDatabase, keyPair);
		storageProbe.catch(() => {});
		try {
			await boundedTimeout(rootValue, storageProbe, timeoutMs);
		} catch {
			return Object.freeze({ secureContext: true, cryptography: "ready", persistentKeyStorage: "failed", issue: runtimeIssue("secure_storage_probe_failed") });
		}
		return Object.freeze({ secureContext: true, cryptography: "ready", persistentKeyStorage: "ready", issue: null });
	}

	return Object.freeze({
		checkViewerRuntime, connectionReadiness, runtimeIssue,
		contract: Object.freeze({ readyCode, checkingCode, issues, timeoutMs: 5000 }),
	});
}));
