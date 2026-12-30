(() => {
	"use strict";

	const schemaVersion = 1;
	const timeoutSeconds = 20;
	const maximumPreparationLifetimeSeconds = 60;
	let running = false;

	class ProbeFailure extends Error {
		constructor(stage) {
			super("Viewer TURN probe failed");
			this.stage = stage;
		}
	}

	function exactKeys(value, keys) {
		if (!value || typeof value !== "object" || Array.isArray(value)) return false;
		const actual = Object.keys(value).sort();
		const expected = keys.slice().sort();
		return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
	}

	function canonicalProbeID(value) {
		if (typeof value !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(value)) return false;
		try {
			const standard = value.replace(/-/g, "+").replace(/_/g, "/") + "==";
			const binary = atob(standard);
			if (binary.length !== 16) return false;
			let encoded = btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
			return encoded === value;
		} catch {
			return false;
		}
	}

	function validBoundedString(value, minimum, maximum) {
		return typeof value === "string" && value.length >= minimum && value.length <= maximum && !/[\u0000-\u001f\u007f]/.test(value);
	}

	function validTURNURL(value) {
		if (!validBoundedString(value, 8, 2048)) return false;
		return /^(turn|turns):/i.test(value) && !/[\s#]/.test(value);
	}

	function validServer(server) {
		return exactKeys(server, ["urls", "username", "credential"]) &&
			Array.isArray(server.urls) && server.urls.length >= 1 && server.urls.length <= 8 && server.urls.every(validTURNURL) &&
			validBoundedString(server.username, 1, 1024) && validBoundedString(server.credential, 1, 1024);
	}

	function validServerSet(servers) {
		return Array.isArray(servers) && servers.length >= 1 && servers.length <= 8 && servers.every(validServer);
	}

	function sharedCredential(left, right) {
		return left.some(a => right.some(b => a.username === b.username && a.credential === b.credential));
	}

	function validPreparationEnvelope(payload, nowSeconds = Math.floor(Date.now() / 1000)) {
		if (!exactKeys(payload, ["schemaVersion", "preparation"]) || payload.schemaVersion !== schemaVersion) return false;
		const preparation = payload.preparation;
		if (!exactKeys(preparation, ["schemaVersion", "probeId", "deadline", "timeoutSeconds", "offererServers", "answererServers"]) ||
			preparation.schemaVersion !== schemaVersion || !canonicalProbeID(preparation.probeId) ||
			!Number.isSafeInteger(preparation.deadline) || preparation.deadline <= nowSeconds || preparation.deadline > nowSeconds + maximumPreparationLifetimeSeconds ||
			preparation.timeoutSeconds !== timeoutSeconds || !validServerSet(preparation.offererServers) || !validServerSet(preparation.answererServers) ||
			sharedCredential(preparation.offererServers, preparation.answererServers)) return false;
		return true;
	}

	function validReceipt(payload) {
		if (!exactKeys(payload, ["schemaVersion", "probe"]) || payload.schemaVersion !== schemaVersion) return false;
		const probe = payload.probe;
		if (!exactKeys(probe, ["schemaVersion", "vantage", "outcome", "stage"]) || probe.schemaVersion !== schemaVersion || probe.vantage !== "viewer") return false;
		return (probe.outcome === "passed" && probe.stage === "complete") ||
			(probe.outcome === "failed" && ["credentials", "allocation", "echo"].includes(probe.stage)) ||
			(probe.outcome === "suppressed" && ["unsupported", "busy"].includes(probe.stage));
	}

	function fixedResult(outcome, stage) {
		return Object.freeze({outcome, stage});
	}

	function remainingMilliseconds(deadline) {
		return Math.max(1, deadline - Date.now());
	}

	function waitForEvent(target, eventName, deadline, stage, signal, abortStage) {
		return new Promise((resolve, reject) => {
			let timer = 0;
			const cleanup = () => {
				clearTimeout(timer);
				target.removeEventListener(eventName, success);
				signal?.removeEventListener("abort", aborted);
			};
			const success = event => { cleanup(); resolve(event); };
			const aborted = () => { cleanup(); reject(new ProbeFailure(abortStage())); };
			if (signal?.aborted) { aborted(); return; }
			timer = setTimeout(() => { cleanup(); reject(new ProbeFailure(stage)); }, remainingMilliseconds(deadline));
			target.addEventListener(eventName, success, {once: true});
			signal?.addEventListener("abort", aborted, {once: true});
		});
	}

	async function waitForGatheringComplete(peer, deadline, signal, abortStage) {
		if (peer.iceGatheringState === "complete") return;
		await waitForEvent(peer, "icegatheringstatechange", deadline, "allocation", signal, abortStage).then(async () => {
			if (peer.iceGatheringState !== "complete") await waitForGatheringComplete(peer, deadline, signal, abortStage);
		});
	}

	function selectedCandidatePair(report) {
		for (const stat of report.values()) {
			if (stat.type === "transport" && typeof stat.selectedCandidatePairId === "string") {
				const pair = report.get(stat.selectedCandidatePairId);
				if (pair?.type === "candidate-pair") return pair;
			}
		}
		for (const stat of report.values()) {
			if (stat.type === "candidate-pair" && (stat.selected === true || (stat.nominated === true && stat.state === "succeeded"))) return stat;
		}
		return null;
	}

	async function relayPairSelected(peer) {
		const report = await peer.getStats();
		const pair = selectedCandidatePair(report);
		if (!pair) return false;
		const local = report.get(pair.localCandidateId);
		const remote = report.get(pair.remoteCandidateId);
		return local?.type === "local-candidate" && remote?.type === "remote-candidate" &&
			local.candidateType === "relay" && remote.candidateType === "relay";
	}

	async function waitForRelayPair(peer, deadline, signal, abortStage) {
		while (Date.now() < deadline) {
			if (signal?.aborted) throw new ProbeFailure(abortStage());
			try {
				if (await relayPairSelected(peer)) return;
			} catch {
				// Stats can be briefly incomplete while the selected pair is committed.
			}
			await new Promise(resolve => setTimeout(resolve, Math.min(50, remainingMilliseconds(deadline))));
		}
		throw new ProbeFailure("allocation");
	}

	async function bytesFromMessage(value) {
		if (value instanceof ArrayBuffer) return new Uint8Array(value);
		if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
		if (typeof Blob !== "undefined" && value instanceof Blob) return new Uint8Array(await value.arrayBuffer());
		throw new ProbeFailure("echo");
	}

	function equalBytes(left, right) {
		if (left.length !== right.length) return false;
		let difference = 0;
		for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
		return difference === 0;
	}

	async function execute(preparation, options = {}) {
		const signal = options.signal;
		const abortStage = typeof options.abortStage === "function" ? options.abortStage : () => "local_policy";
		const absoluteDeadline = Math.min(preparation.deadline * 1000, Date.now() + preparation.timeoutSeconds * 1000);
		const offerer = new RTCPeerConnection({iceServers: preparation.offererServers, iceTransportPolicy: "relay"});
		const answerer = new RTCPeerConnection({iceServers: preparation.answererServers, iceTransportPolicy: "relay"});
		let stage = "allocation";
		let echoChannelTimer = 0;
		try {
			const echoChannelPromise = new Promise((resolve, reject) => {
				echoChannelTimer = setTimeout(() => reject(new ProbeFailure("allocation")), remainingMilliseconds(absoluteDeadline));
				answerer.addEventListener("datachannel", event => {
					clearTimeout(echoChannelTimer);
					echoChannelTimer = 0;
					event.channel.binaryType = "arraybuffer";
					event.channel.addEventListener("message", message => {
						if (typeof message.data === "string") return;
						event.channel.send(message.data);
					});
					resolve(event.channel);
				}, {once: true});
			});
			// Mark the promise handled even if an earlier WebRTC operation exits
			// before the datachannel event can be awaited.
			void echoChannelPromise.catch(() => {});
			const channel = offerer.createDataChannel("openfield-viewer-turn-probe", {ordered: true});
			channel.binaryType = "arraybuffer";
			const offer = await offerer.createOffer();
			await offerer.setLocalDescription(offer);
			await waitForGatheringComplete(offerer, absoluteDeadline, signal, abortStage);
			await answerer.setRemoteDescription(offerer.localDescription);
			const answer = await answerer.createAnswer();
			await answerer.setLocalDescription(answer);
			await waitForGatheringComplete(answerer, absoluteDeadline, signal, abortStage);
			await offerer.setRemoteDescription(answerer.localDescription);
			await echoChannelPromise;
			if (channel.readyState !== "open") await waitForEvent(channel, "open", absoluteDeadline, "allocation", signal, abortStage);
			await Promise.all([waitForRelayPair(offerer, absoluteDeadline, signal, abortStage), waitForRelayPair(answerer, absoluteDeadline, signal, abortStage)]);

			stage = "echo";
			const challenge = new Uint8Array(32);
			crypto.getRandomValues(challenge);
			const echoed = waitForEvent(channel, "message", absoluteDeadline, "echo", signal, abortStage);
			channel.send(challenge);
			const message = await echoed;
			const received = await bytesFromMessage(message.data);
			if (!equalBytes(challenge, received)) throw new ProbeFailure("echo");
			return fixedResult("passed", "complete");
		} catch (error) {
			const failureStage = error instanceof ProbeFailure ? error.stage : stage;
			if (failureStage === "local_policy" || failureStage === "visibility") return fixedResult("suppressed", failureStage);
			return fixedResult("failed", failureStage);
		} finally {
			clearTimeout(echoChannelTimer);
			offerer.close();
			answerer.close();
		}
	}

	async function run(payload, options = {}) {
		if (running) return fixedResult("suppressed", "busy");
		if (typeof RTCPeerConnection !== "function" || !globalThis.crypto || typeof globalThis.crypto.getRandomValues !== "function") {
			return fixedResult("suppressed", "unsupported");
		}
		if (!validPreparationEnvelope(payload)) return fixedResult("failed", "credentials");
		running = true;
		try {
			return await execute(payload.preparation, options);
		} finally {
			running = false;
		}
	}

	globalThis.OpenFieldViewerTURNProbe = Object.freeze({
		schemaVersion,
		validPreparationEnvelope,
		validReceipt,
		run,
	});
})();
