(function (root, factory) {
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	else root.OpenFieldDirectorySnapshot = Object.freeze(api);
}(typeof globalThis === "object" ? globalThis : this, function () {
	"use strict";

	const encoder = new TextEncoder();
	const decoder = new TextDecoder("utf-8", { fatal: true });
	const maxSnapshotBytes = 64 * 1024 * 1024;
	const maxEntries = 1024;
	const maxDepth = 16;
	const maxComponentBytes = 180;
	const maxRelativePathBytes = 1024;
	const maxManifestBytes = 256 * 1024;

	function directoryError(code, message) {
		const error = new Error(message);
		error.code = code;
		return error;
	}

	function validComponent(name) {
		if (typeof name !== "string" || name.length === 0 || name === "." || name === ".." ||
			/[\x00-\x1f\x7f/\\]/u.test(name) || name.startsWith(".openfield-upload-") || name.startsWith(".openfield-directory-")) return false;
		const bytes = encoder.encode(name);
		try { return bytes.length <= maxComponentBytes && decoder.decode(bytes) === name; }
		catch { return false; }
	}

	function validArchiveRootName(name) {
		if (typeof name !== "string" || name.length === 0 || name === "." || name === ".." ||
			/[\x00-\x1f\x7f/\\]/u.test(name) || name.startsWith(".openfield-upload-")) return false;
		const bytes = encoder.encode(name);
		try { return bytes.length <= maxComponentBytes && decoder.decode(bytes) === name; }
		catch { return false; }
	}

	function compareUTF8(left, right) {
		const a = encoder.encode(left);
		const b = encoder.encode(right);
		const length = Math.min(a.length, b.length);
		for (let index = 0; index < length; index += 1) {
			if (a[index] !== b[index]) return a[index] - b[index];
		}
		return a.length - b.length;
	}

	function canonicalManifestBytes(entries) {
		// Go encoding/json escapes HTML-sensitive runes and the two JavaScript
		// line separators. Match that exact byte representation so the Agent can
		// reject every non-canonical manifest without browser-specific variants.
		const json = JSON.stringify({ version: 1, entries })
			.replace(/&/gu, "\\u0026")
			.replace(/</gu, "\\u003c")
			.replace(/>/gu, "\\u003e")
			.replace(/\u2028/gu, "\\u2028")
			.replace(/\u2029/gu, "\\u2029");
		return encoder.encode(json);
	}

	function equalBytes(left, right) {
		if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array) || left.length !== right.length) return false;
		for (let index = 0; index < left.length; index += 1) {
			if (left[index] !== right[index]) return false;
		}
		return true;
	}

	function validRelativePath(value) {
		if (typeof value !== "string" || value.length === 0 || value.includes("\\")) return false;
		const bytes = encoder.encode(value);
		if (bytes.length > maxRelativePathBytes) return false;
		try { if (decoder.decode(bytes) !== value) return false; }
		catch { return false; }
		const parts = value.split("/");
		return parts.length >= 1 && parts.length <= maxDepth && parts.join("/") === value && parts.every(validComponent);
	}

	function parseDirectorySnapshot(value) {
		const bytes = value instanceof Uint8Array ? value : (value instanceof ArrayBuffer ? new Uint8Array(value) : null);
		if (!bytes || bytes.length < 8 || bytes.length > maxSnapshotBytes || bytes[0] !== 79 || bytes[1] !== 70 || bytes[2] !== 68 || bytes[3] !== 49) {
			throw directoryError("invalid_directory", "OFD1 目录快照头无效");
		}
		const manifestLength = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(4);
		if (manifestLength < 1 || manifestLength > maxManifestBytes || manifestLength > bytes.length - 8) {
			throw directoryError("invalid_directory", "OFD1 目录清单长度无效");
		}
		const manifestBytes = bytes.slice(8, 8 + manifestLength);
		let manifest;
		try { manifest = JSON.parse(decoder.decode(manifestBytes)); }
		catch { throw directoryError("invalid_directory", "OFD1 目录清单不是规范 UTF-8 JSON"); }
		if (!manifest || Array.isArray(manifest) || Object.keys(manifest).sort().join(",") !== "entries,version" ||
			manifest.version !== 1 || !Array.isArray(manifest.entries) || manifest.entries.length > maxEntries) {
			throw directoryError("invalid_directory", "OFD1 目录清单结构无效");
		}
		const entries = [];
		const files = [];
		const knownDirectories = new Set([""]);
		let previous = "";
		let contentOffset = 8 + manifestLength;
		let contentBytes = 0;
		for (let index = 0; index < manifest.entries.length; index += 1) {
			const entry = manifest.entries[index];
			if (!entry || Array.isArray(entry) || Object.keys(entry).sort().join(",") !== "kind,path,size" ||
				!validRelativePath(entry.path) || !Number.isSafeInteger(entry.size) || entry.size < 0 || entry.size > maxSnapshotBytes ||
				(index > 0 && compareUTF8(previous, entry.path) >= 0)) {
				throw directoryError("invalid_directory", "OFD1 目录项无效或未按 UTF-8 排序");
			}
			const separator = entry.path.lastIndexOf("/");
			const parent = separator < 0 ? "" : entry.path.slice(0, separator);
			if (!knownDirectories.has(parent)) throw directoryError("invalid_directory", "OFD1 目录项缺少父目录");
			if (entry.kind === "directory") {
				if (entry.size !== 0) throw directoryError("invalid_directory", "OFD1 目录项长度必须为零");
				knownDirectories.add(entry.path);
			} else if (entry.kind === "file") {
				if (contentBytes > maxSnapshotBytes - entry.size) throw directoryError("directory_too_large", "OFD1 文件正文超过目录快照上限");
				if (contentOffset > bytes.length - entry.size) throw directoryError("invalid_directory", "OFD1 文件正文长度不足");
				files.push(Object.freeze({ path: entry.path, offset: contentOffset, size: entry.size }));
				contentBytes += entry.size;
				contentOffset += entry.size;
			} else {
				throw directoryError("invalid_directory", "OFD1 目录项类型无效");
			}
			entries.push(Object.freeze({ path: entry.path, kind: entry.kind, size: entry.size }));
			previous = entry.path;
		}
		if (contentOffset !== bytes.length || !equalBytes(canonicalManifestBytes(entries), manifestBytes)) {
			throw directoryError("invalid_directory", "OFD1 清单不是规范编码或正文长度不匹配");
		}
		return Object.freeze({
			entries: Object.freeze(entries), files: Object.freeze(files), contentBytes,
			prefixBytes: 8 + manifestLength,
		});
	}

	const crcTable = (() => {
		const table = new Uint32Array(256);
		for (let index = 0; index < table.length; index += 1) {
			let value = index;
			for (let bit = 0; bit < 8; bit += 1) value = value & 1 ? (value >>> 1) ^ 0xedb88320 : value >>> 1;
			table[index] = value >>> 0;
		}
		return table;
	})();

	function crc32(bytes) {
		let value = 0xffffffff;
		for (const byte of bytes) value = (value >>> 8) ^ crcTable[(value ^ byte) & 0xff];
		return (value ^ 0xffffffff) >>> 0;
	}

	function buildDirectoryZip(value, rootName) {
		if (!validArchiveRootName(rootName)) throw directoryError("invalid_directory", "ZIP 根目录名称无效");
		const snapshot = value instanceof Uint8Array ? value : (value instanceof ArrayBuffer ? new Uint8Array(value) : null);
		if (!snapshot) throw directoryError("invalid_directory", "OFD1 目录快照无效");
		const parsed = parseDirectorySnapshot(snapshot);
		const fileByPath = new Map(parsed.files.map(file => [file.path, file]));
		const items = [{ path: `${rootName}/`, directory: true, body: new Uint8Array(0) }];
		for (const entry of parsed.entries) {
			const directory = entry.kind === "directory";
			const file = directory ? null : fileByPath.get(entry.path);
			if (!directory && (!file || file.size !== entry.size)) throw directoryError("invalid_directory", "OFD1 文件范围无效");
			items.push({
				path: `${rootName}/${entry.path}${directory ? "/" : ""}`, directory,
				body: directory ? new Uint8Array(0) : snapshot.subarray(file.offset, file.offset + file.size),
			});
		}
		let localBytes = 0;
		let centralBytes = 0;
		for (const item of items) {
			item.name = encoder.encode(item.path);
			if (item.name.length < 1 || item.name.length > 0xffff || item.body.length > 0xffffffff) throw directoryError("directory_too_large", "ZIP 目录项超过格式上限");
			item.crc = item.directory ? 0 : crc32(item.body);
			item.localOffset = localBytes;
			localBytes += 30 + item.name.length + item.body.length;
			centralBytes += 46 + item.name.length;
		}
		const totalBytes = localBytes + centralBytes + 22;
		if (!Number.isSafeInteger(totalBytes) || totalBytes > 0xffffffff || items.length > 0xffff) throw directoryError("directory_too_large", "ZIP 目录快照超过格式上限");
		const archive = new Uint8Array(totalBytes);
		const view = new DataView(archive.buffer);
		let offset = 0;
		for (const item of items) {
			view.setUint32(offset, 0x04034b50, true);
			view.setUint16(offset + 4, 20, true);
			view.setUint16(offset + 6, 0x0800, true);
			view.setUint16(offset + 8, 0, true);
			view.setUint16(offset + 10, 0, true);
			view.setUint16(offset + 12, 33, true);
			view.setUint32(offset + 14, item.crc, true);
			view.setUint32(offset + 18, item.body.length, true);
			view.setUint32(offset + 22, item.body.length, true);
			view.setUint16(offset + 26, item.name.length, true);
			view.setUint16(offset + 28, 0, true);
			archive.set(item.name, offset + 30);
			archive.set(item.body, offset + 30 + item.name.length);
			offset += 30 + item.name.length + item.body.length;
		}
		const centralOffset = offset;
		for (const item of items) {
			view.setUint32(offset, 0x02014b50, true);
			view.setUint16(offset + 4, 0x0314, true);
			view.setUint16(offset + 6, 20, true);
			view.setUint16(offset + 8, 0x0800, true);
			view.setUint16(offset + 10, 0, true);
			view.setUint16(offset + 12, 0, true);
			view.setUint16(offset + 14, 33, true);
			view.setUint32(offset + 16, item.crc, true);
			view.setUint32(offset + 20, item.body.length, true);
			view.setUint32(offset + 24, item.body.length, true);
			view.setUint16(offset + 28, item.name.length, true);
			view.setUint16(offset + 30, 0, true);
			view.setUint16(offset + 32, 0, true);
			view.setUint16(offset + 34, 0, true);
			view.setUint16(offset + 36, 0, true);
			view.setUint32(offset + 38, item.directory ? ((16877 * 65536 + 16) >>> 0) : ((33188 * 65536) >>> 0), true);
			view.setUint32(offset + 42, item.localOffset, true);
			archive.set(item.name, offset + 46);
			offset += 46 + item.name.length;
		}
		view.setUint32(offset, 0x06054b50, true);
		view.setUint16(offset + 4, 0, true);
		view.setUint16(offset + 6, 0, true);
		view.setUint16(offset + 8, items.length, true);
		view.setUint16(offset + 10, items.length, true);
		view.setUint32(offset + 12, centralBytes, true);
		view.setUint32(offset + 16, centralOffset, true);
		view.setUint16(offset + 20, 0, true);
		if (offset + 22 !== archive.length) throw directoryError("invalid_directory", "ZIP 目录长度计算无效");
		return Object.freeze({
			bytes: archive, entries: parsed.entries.length, files: parsed.files.length, contentBytes: parsed.contentBytes,
		});
	}

	async function readDirectoryChildren(handle) {
		if (!handle || handle.kind !== "directory" || typeof handle.entries !== "function") {
			throw directoryError("invalid_directory", "目录句柄无效");
		}
		const children = [];
		try {
			for await (const item of handle.entries()) {
				if (!Array.isArray(item) || item.length !== 2) throw directoryError("invalid_directory", "目录项格式无效");
				const [name, child] = item;
				if (!validComponent(name) || !child || child.name !== name || (child.kind !== "directory" && child.kind !== "file")) {
					throw directoryError("invalid_directory", "目录项名称或类型无效");
				}
				children.push({ name, handle: child });
			}
		} catch (error) {
			if (error?.code) throw error;
			throw directoryError("directory_changed", "读取目录时内容发生变化");
		}
		children.sort((left, right) => compareUTF8(left.name, right.name));
		for (let index = 1; index < children.length; index += 1) {
			if (children[index - 1].name === children[index].name) throw directoryError("invalid_directory", "目录包含重复名称");
		}
		return children;
	}

	async function buildDirectorySnapshot(rootHandle, options = {}) {
		if (!rootHandle || rootHandle.kind !== "directory" || !validComponent(rootHandle.name)) {
			throw directoryError("invalid_directory", "所选目录名称无效");
		}
		const cancelled = typeof options.cancelled === "function" ? options.cancelled : () => false;
		const checkCancelled = () => {
			if (cancelled()) throw directoryError("directory_cancelled", "目录快照创建已取消");
		};
		const entries = [];
		const fileBodies = new Map();
		let contentBytes = 0;

		async function walk(directory, prefix, depth) {
			checkCancelled();
			const children = await readDirectoryChildren(directory);
			for (const child of children) {
				checkCancelled();
				const relative = prefix ? `${prefix}/${child.name}` : child.name;
				if (depth > maxDepth || encoder.encode(relative).length > maxRelativePathBytes) throw directoryError("directory_too_large", "目录相对路径或层级超过上限");
				if (entries.length >= maxEntries) throw directoryError("directory_too_large", "目录条目超过上限");
				if (child.handle.kind === "directory") {
					entries.push({ path: relative, kind: "directory", size: 0 });
					await walk(child.handle, relative, depth + 1);
					continue;
				}
				let file;
				try { file = await child.handle.getFile(); }
				catch { throw directoryError("directory_changed", "读取文件时目录发生变化"); }
				if (!file || !Number.isSafeInteger(file.size) || file.size < 0 || file.size > maxSnapshotBytes ||
					typeof file.arrayBuffer !== "function" || (typeof file.name === "string" && file.name !== child.name)) {
					throw directoryError("invalid_directory", "目录包含不可读取的文件");
				}
				if (contentBytes > maxSnapshotBytes - file.size) throw directoryError("directory_too_large", "目录内容超过上限");
				let bytes;
				checkCancelled();
				try { bytes = new Uint8Array(await file.arrayBuffer()); }
				catch { throw directoryError("directory_changed", "读取文件时内容发生变化"); }
				checkCancelled();
				if (bytes.length !== file.size) throw directoryError("directory_changed", "文件长度在读取时发生变化");
				try {
					const after = await child.handle.getFile();
					if (!after || after.size !== file.size || (Number.isSafeInteger(file.lastModified) && Number.isSafeInteger(after.lastModified) && after.lastModified !== file.lastModified)) {
						throw directoryError("directory_changed", "文件在读取时发生变化");
					}
				} catch (error) {
					if (error?.code) throw error;
					throw directoryError("directory_changed", "复核文件时目录发生变化");
				}
				entries.push({ path: relative, kind: "file", size: bytes.length });
				fileBodies.set(relative, bytes);
				contentBytes += bytes.length;
			}
		}

		await walk(rootHandle, "", 1);
		checkCancelled();
		entries.sort((left, right) => compareUTF8(left.path, right.path));
		const manifest = canonicalManifestBytes(entries);
		if (manifest.length < 1 || manifest.length > maxManifestBytes) throw directoryError("directory_too_large", "目录清单超过上限");
		const size = 8 + manifest.length + contentBytes;
		if (!Number.isSafeInteger(size) || size > maxSnapshotBytes) throw directoryError("directory_too_large", "目录快照超过上限");
		const snapshot = new Uint8Array(size);
		snapshot.set([79, 70, 68, 49], 0); // OFD1
		new DataView(snapshot.buffer).setUint32(4, manifest.length);
		snapshot.set(manifest, 8);
		let offset = 8 + manifest.length;
		for (const entry of entries) {
			checkCancelled();
			if (entry.kind !== "file") continue;
			const body = fileBodies.get(entry.path);
			if (!(body instanceof Uint8Array) || body.length !== entry.size) throw directoryError("invalid_directory", "目录文件正文缺失");
			snapshot.set(body, offset);
			offset += body.length;
		}
		if (offset !== snapshot.length) throw directoryError("invalid_directory", "目录快照长度无效");
		return Object.freeze({
			name: rootHandle.name,
			bytes: snapshot,
			entries: entries.length,
			files: fileBodies.size,
			contentBytes,
		});
	}

	return Object.freeze({
		buildDirectorySnapshot,
		buildDirectoryZip,
		canonicalManifestBytes,
		compareUTF8,
		parseDirectorySnapshot,
		validComponent,
		limits: Object.freeze({ maxSnapshotBytes, maxEntries, maxDepth, maxComponentBytes, maxRelativePathBytes, maxManifestBytes }),
	});
}));
