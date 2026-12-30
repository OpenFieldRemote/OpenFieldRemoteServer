(function (root, factory) {
	"use strict";
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldTerminalEmulator = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
	"use strict";

	const minColumns = 20;
	const maxColumns = 400;
	const minRows = 5;
	const maxRows = 200;
	const maxScrollbackRows = 1000;
	const maxControlBytes = 4096;
	const maxCSIBytes = 256;
	const maxRepliesPerFeed = 8;
	const maxAutomaticReplies = 64;
	const maxSnapshotRuns = 8192;
	const maxCellTextLength = 32;
	const keyKeys = Object.freeze(["alt", "ctrl", "key", "meta", "shift"]);
	const modeKeys = Object.freeze(["applicationCursor", "bracketedPaste"]);

	function validSize(columns, rows) {
		return Number.isInteger(columns) && columns >= minColumns && columns <= maxColumns &&
			Number.isInteger(rows) && rows >= minRows && rows <= maxRows;
	}

	function exactKeys(value, keys) {
		return value && typeof value === "object" && !Array.isArray(value) &&
			Object.keys(value).sort().join("\n") === keys.slice().sort().join("\n");
	}

	function clamp(value, minimum, maximum) {
		return Math.max(minimum, Math.min(maximum, value));
	}

	function defaultAttributes() {
		return { fg: "default", bg: "default", bold: false, faint: false, italic: false, underline: false, blink: false, inverse: false, conceal: false, strike: false };
	}

	function cloneAttributes(value) {
		return { fg: value.fg, bg: value.bg, bold: value.bold, faint: value.faint, italic: value.italic, underline: value.underline, blink: value.blink, inverse: value.inverse, conceal: value.conceal, strike: value.strike };
	}

	function sameAttributes(left, right) {
		return left.fg === right.fg && left.bg === right.bg && left.bold === right.bold && left.faint === right.faint &&
			left.italic === right.italic && left.underline === right.underline && left.blink === right.blink &&
			left.inverse === right.inverse && left.conceal === right.conceal && left.strike === right.strike;
	}

	function blankCell(attributes) {
		return { text: " ", width: 1, continuation: false, attributes: cloneAttributes(attributes || defaultAttributes()) };
	}

	function blankLine(columns, attributes) {
		return Array.from({ length: columns }, () => blankCell(attributes));
	}

	function createBuffer(columns, rows) {
		return {
			lines: Array.from({ length: rows }, () => blankLine(columns)), cursorRow: 0, cursorColumn: 0,
			savedRow: 0, savedColumn: 0, scrollTop: 0, scrollBottom: rows - 1, pendingWrap: false,
		};
	}

	function isCombining(codePoint, character) {
		return /\p{Mark}/u.test(character) || codePoint === 0x200d || codePoint >= 0xfe00 && codePoint <= 0xfe0f ||
			codePoint >= 0xe0100 && codePoint <= 0xe01ef;
	}

	function isWide(codePoint) {
		return codePoint >= 0x1100 && (
			codePoint <= 0x115f || codePoint === 0x2329 || codePoint === 0x232a ||
			codePoint >= 0x2e80 && codePoint <= 0xa4cf && codePoint !== 0x303f ||
			codePoint >= 0xac00 && codePoint <= 0xd7a3 || codePoint >= 0xf900 && codePoint <= 0xfaff ||
			codePoint >= 0xfe10 && codePoint <= 0xfe19 || codePoint >= 0xfe30 && codePoint <= 0xfe6f ||
			codePoint >= 0xff00 && codePoint <= 0xff60 || codePoint >= 0xffe0 && codePoint <= 0xffe6 ||
			codePoint >= 0x1f000 && codePoint <= 0x1faff || codePoint >= 0x20000 && codePoint <= 0x3fffd
		);
	}

	function characterWidth(character) {
		const codePoint = character.codePointAt(0);
		if (isCombining(codePoint, character)) return 0;
		if (codePoint < 0x20 || codePoint >= 0x7f && codePoint < 0xa0) return 0;
		return isWide(codePoint) ? 2 : 1;
	}

	function canonicalColor(kind, values) {
		if (kind === "index") return `index:${clamp(values[0], 0, 255)}`;
		return `rgb:${clamp(values[0], 0, 255)},${clamp(values[1], 0, 255)},${clamp(values[2], 0, 255)}`;
	}

	function parseParameters(source) {
		if (source.length > maxCSIBytes) return null;
		let prefix = "";
		if (source && "?<=>".includes(source[0])) {
			prefix = source[0];
			source = source.slice(1);
		}
		if (/[^0-9;:]/u.test(source)) return null;
		const parts = source.replace(/:/gu, ";").split(";");
		if (parts.length > 24) return null;
		const values = parts.map(value => value === "" ? 0 : Number(value));
		if (values.some(value => !Number.isInteger(value) || value < 0 || value > 65535)) return null;
		return { prefix, values };
	}

	function freezeSnapshot(value) {
		for (const line of value.lines) {
			for (const run of line) {
				Object.freeze(run.attributes);
				Object.freeze(run);
			}
			Object.freeze(line);
		}
		Object.freeze(value.lines);
		Object.freeze(value.cursor);
		Object.freeze(value.modes);
		return Object.freeze(value);
	}

	function create(columns, rows) {
		if (!validSize(columns, rows)) return null;
		let currentColumns = columns;
		let currentRows = rows;
		let primary = createBuffer(columns, rows);
		let alternate = createBuffer(columns, rows);
		let active = primary;
		let alternateActive = false;
		let scrollback = [];
		let attributes = defaultAttributes();
		let parserState = "ground";
		let control = "";
		let controlLength = 0;
		let charsetReturnState = "ground";
		let insertMode = false;
		let originMode = false;
		let autoWrap = true;
		let applicationCursor = false;
		let bracketedPaste = false;
		let cursorVisible = true;
		let automaticRepliesRemaining = maxAutomaticReplies;

		function clearWideAt(line, column) {
			if (column < 0 || column >= currentColumns) return;
			if (line[column].continuation && column > 0) {
				line[column - 1] = blankCell(attributes);
				line[column] = blankCell(attributes);
				return;
			}
			if (line[column].width === 2) {
				line[column] = blankCell(attributes);
				if (column + 1 < currentColumns) line[column + 1] = blankCell(attributes);
			}
		}

		function eraseCell(line, column) {
			clearWideAt(line, column);
			line[column] = blankCell(attributes);
		}

		function appendScrollback(line) {
			if (alternateActive || active.scrollTop !== 0 || active.scrollBottom !== currentRows - 1) return;
			scrollback.push(line.map(cell => ({ text: cell.text, width: cell.width, continuation: cell.continuation, attributes: cloneAttributes(cell.attributes) })));
			if (scrollback.length > maxScrollbackRows) scrollback = scrollback.slice(-maxScrollbackRows);
		}

		function scrollUp(count) {
			count = clamp(count || 1, 1, active.scrollBottom - active.scrollTop + 1);
			for (let index = 0; index < count; index += 1) {
				const removed = active.lines.splice(active.scrollTop, 1)[0];
				appendScrollback(removed);
				active.lines.splice(active.scrollBottom, 0, blankLine(currentColumns, attributes));
			}
		}

		function scrollDown(count) {
			count = clamp(count || 1, 1, active.scrollBottom - active.scrollTop + 1);
			for (let index = 0; index < count; index += 1) {
				active.lines.splice(active.scrollBottom, 1);
				active.lines.splice(active.scrollTop, 0, blankLine(currentColumns, attributes));
			}
		}

		function index() {
			active.pendingWrap = false;
			if (active.cursorRow === active.scrollBottom) scrollUp(1);
			else active.cursorRow = Math.min(currentRows - 1, active.cursorRow + 1);
		}

		function reverseIndex() {
			active.pendingWrap = false;
			if (active.cursorRow === active.scrollTop) scrollDown(1);
			else active.cursorRow = Math.max(0, active.cursorRow - 1);
		}

		function carriageReturn() {
			active.cursorColumn = 0;
			active.pendingWrap = false;
		}

		function cursorTo(row, column) {
			const top = originMode ? active.scrollTop : 0;
			const bottom = originMode ? active.scrollBottom : currentRows - 1;
			active.cursorRow = clamp(top + row, top, bottom);
			active.cursorColumn = clamp(column, 0, currentColumns - 1);
			active.pendingWrap = false;
		}

		function insertCharacters(count) {
			const line = active.lines[active.cursorRow];
			count = clamp(count || 1, 1, currentColumns - active.cursorColumn);
			clearWideAt(line, active.cursorColumn);
			line.splice(active.cursorColumn, 0, ...Array.from({ length: count }, () => blankCell(attributes)));
			line.length = currentColumns;
			if (line[currentColumns - 1].continuation) line[currentColumns - 1] = blankCell(attributes);
		}

		function deleteCharacters(count) {
			const line = active.lines[active.cursorRow];
			count = clamp(count || 1, 1, currentColumns - active.cursorColumn);
			clearWideAt(line, active.cursorColumn);
			line.splice(active.cursorColumn, count);
			while (line.length < currentColumns) line.push(blankCell(attributes));
		}

		function eraseCharacters(count) {
			const end = Math.min(currentColumns, active.cursorColumn + clamp(count || 1, 1, currentColumns));
			for (let column = active.cursorColumn; column < end; column += 1) eraseCell(active.lines[active.cursorRow], column);
		}

		function insertLines(count) {
			if (active.cursorRow < active.scrollTop || active.cursorRow > active.scrollBottom) return;
			count = clamp(count || 1, 1, active.scrollBottom - active.cursorRow + 1);
			active.lines.splice(active.cursorRow, 0, ...Array.from({ length: count }, () => blankLine(currentColumns, attributes)));
			active.lines.splice(active.scrollBottom + 1, count);
		}

		function deleteLines(count) {
			if (active.cursorRow < active.scrollTop || active.cursorRow > active.scrollBottom) return;
			count = clamp(count || 1, 1, active.scrollBottom - active.cursorRow + 1);
			active.lines.splice(active.cursorRow, count);
			active.lines.splice(active.scrollBottom - count + 1, 0, ...Array.from({ length: count }, () => blankLine(currentColumns, attributes)));
		}

		function eraseLine(mode) {
			const line = active.lines[active.cursorRow];
			let start = 0;
			let end = currentColumns - 1;
			if (mode === 0) start = active.cursorColumn;
			else if (mode === 1) end = active.cursorColumn;
			for (let column = start; column <= end; column += 1) eraseCell(line, column);
		}

		function eraseDisplay(mode) {
			if (mode === 2 || mode === 3) {
				for (let row = 0; row < currentRows; row += 1) active.lines[row] = blankLine(currentColumns, attributes);
				if (mode === 3) scrollback = [];
				return;
			}
			if (mode === 0) {
				eraseLine(0);
				for (let row = active.cursorRow + 1; row < currentRows; row += 1) active.lines[row] = blankLine(currentColumns, attributes);
			} else if (mode === 1) {
				eraseLine(1);
				for (let row = 0; row < active.cursorRow; row += 1) active.lines[row] = blankLine(currentColumns, attributes);
			}
		}

		function putCharacter(character) {
			const width = characterWidth(character);
			if (width === 0) {
				let row = active.cursorRow;
				let column = active.pendingWrap ? currentColumns - 1 : active.cursorColumn - 1;
				if (column < 0 && row > 0) { row -= 1; column = currentColumns - 1; }
				const line = active.lines[row];
				while (column > 0 && line[column]?.continuation) column -= 1;
				if (line?.[column] && line[column].text !== " " && line[column].text.length + character.length <= maxCellTextLength) line[column].text += character;
				return;
			}
			if (active.pendingWrap) {
				if (autoWrap) { carriageReturn(); index(); }
				else active.pendingWrap = false;
			}
			if (width === 2 && active.cursorColumn === currentColumns - 1) {
				if (autoWrap) { carriageReturn(); index(); }
				else return;
			}
			const line = active.lines[active.cursorRow];
			if (insertMode) insertCharacters(width);
			clearWideAt(line, active.cursorColumn);
			if (width === 2) clearWideAt(line, active.cursorColumn + 1);
			line[active.cursorColumn] = { text: character, width, continuation: false, attributes: cloneAttributes(attributes) };
			if (width === 2) line[active.cursorColumn + 1] = { text: "", width: 0, continuation: true, attributes: cloneAttributes(attributes) };
			if (active.cursorColumn + width >= currentColumns) {
				active.cursorColumn = currentColumns - 1;
				active.pendingWrap = autoWrap;
			} else active.cursorColumn += width;
		}

		function setMode(prefix, values, enabled) {
			for (const raw of values.length ? values : [0]) {
				if (prefix === "?") {
					switch (raw) {
					case 1: applicationCursor = enabled; break;
					case 6: originMode = enabled; cursorTo(0, 0); break;
					case 7: autoWrap = enabled; if (!enabled) active.pendingWrap = false; break;
					case 25: cursorVisible = enabled; break;
					case 47:
					case 1047:
					case 1049:
						if (enabled && !alternateActive) {
							if (raw === 1049) { primary.savedRow = primary.cursorRow; primary.savedColumn = primary.cursorColumn; alternate = createBuffer(currentColumns, currentRows); }
							active = alternate; alternateActive = true;
						} else if (!enabled && alternateActive) {
							active = primary; alternateActive = false;
							if (raw === 1049) { primary.cursorRow = primary.savedRow; primary.cursorColumn = primary.savedColumn; primary.pendingWrap = false; }
						}
						break;
					case 2004: bracketedPaste = enabled; break;
					}
				} else if (raw === 4) insertMode = enabled;
			}
		}

		function applySGR(values) {
			if (!values.length) values = [0];
			for (let index = 0; index < values.length; index += 1) {
				const value = values[index];
				if (value === 0) attributes = defaultAttributes();
				else if (value === 1) attributes.bold = true;
				else if (value === 2) attributes.faint = true;
				else if (value === 3) attributes.italic = true;
				else if (value === 4 || value === 21) attributes.underline = true;
				else if (value === 5 || value === 6) attributes.blink = true;
				else if (value === 7) attributes.inverse = true;
				else if (value === 8) attributes.conceal = true;
				else if (value === 9) attributes.strike = true;
				else if (value === 22) { attributes.bold = false; attributes.faint = false; }
				else if (value === 23) attributes.italic = false;
				else if (value === 24) attributes.underline = false;
				else if (value === 25) attributes.blink = false;
				else if (value === 27) attributes.inverse = false;
				else if (value === 28) attributes.conceal = false;
				else if (value === 29) attributes.strike = false;
				else if (value >= 30 && value <= 37) attributes.fg = canonicalColor("index", [value - 30]);
				else if (value >= 40 && value <= 47) attributes.bg = canonicalColor("index", [value - 40]);
				else if (value >= 90 && value <= 97) attributes.fg = canonicalColor("index", [value - 90 + 8]);
				else if (value >= 100 && value <= 107) attributes.bg = canonicalColor("index", [value - 100 + 8]);
				else if (value === 39) attributes.fg = "default";
				else if (value === 49) attributes.bg = "default";
				else if ((value === 38 || value === 48) && values[index + 1] === 5 && Number.isInteger(values[index + 2])) {
					attributes[value === 38 ? "fg" : "bg"] = canonicalColor("index", [values[index + 2]]); index += 2;
				} else if ((value === 38 || value === 48) && values[index + 1] === 2 && values.slice(index + 2, index + 5).length === 3) {
					attributes[value === 38 ? "fg" : "bg"] = canonicalColor("rgb", values.slice(index + 2, index + 5)); index += 4;
				}
			}
		}

		function handleCSI(source, final, replies) {
			const parsed = parseParameters(source);
			if (!parsed) return;
			const values = parsed.values;
			const first = (fallback = 1) => values[0] || fallback;
			switch (final) {
			case "A": active.cursorRow = Math.max(originMode ? active.scrollTop : 0, active.cursorRow - first()); active.pendingWrap = false; break;
			case "B": active.cursorRow = Math.min(originMode ? active.scrollBottom : currentRows - 1, active.cursorRow + first()); active.pendingWrap = false; break;
			case "C": active.cursorColumn = Math.min(currentColumns - 1, active.cursorColumn + first()); active.pendingWrap = false; break;
			case "D": active.cursorColumn = Math.max(0, active.cursorColumn - first()); active.pendingWrap = false; break;
			case "E": active.cursorRow = Math.min(currentRows - 1, active.cursorRow + first()); carriageReturn(); break;
			case "F": active.cursorRow = Math.max(0, active.cursorRow - first()); carriageReturn(); break;
			case "G": active.cursorColumn = clamp(first() - 1, 0, currentColumns - 1); active.pendingWrap = false; break;
			case "H":
			case "f": cursorTo((values[0] || 1) - 1, (values[1] || 1) - 1); break;
			case "d": cursorTo((values[0] || 1) - 1, active.cursorColumn); break;
			case "J": eraseDisplay(values[0] || 0); break;
			case "K": eraseLine(values[0] || 0); break;
			case "@": insertCharacters(first()); break;
			case "P": deleteCharacters(first()); break;
			case "X": eraseCharacters(first()); break;
			case "L": insertLines(first()); break;
			case "M": deleteLines(first()); break;
			case "S": scrollUp(first()); break;
			case "T": scrollDown(first()); break;
			case "r": {
				const top = (values[0] || 1) - 1;
				const bottom = (values[1] || currentRows) - 1;
				if (top >= 0 && bottom < currentRows && top < bottom) { active.scrollTop = top; active.scrollBottom = bottom; cursorTo(0, 0); }
				break;
			}
			case "s": active.savedRow = active.cursorRow; active.savedColumn = active.cursorColumn; break;
			case "u": active.cursorRow = clamp(active.savedRow, 0, currentRows - 1); active.cursorColumn = clamp(active.savedColumn, 0, currentColumns - 1); active.pendingWrap = false; break;
			case "m": applySGR(values); break;
			case "h": setMode(parsed.prefix, values, true); break;
			case "l": setMode(parsed.prefix, values, false); break;
			case "c": if (parsed.prefix === "" || parsed.prefix === ">") pushReply(replies, parsed.prefix === ">" ? "\x1b[>0;1;0c" : "\x1b[?1;2c"); break;
			case "n":
				if (values[0] === 5 && parsed.prefix === "") pushReply(replies, "\x1b[0n");
				else if (values[0] === 6) pushReply(replies, `\x1b[${parsed.prefix === "?" ? "?" : ""}${active.cursorRow + 1};${active.cursorColumn + 1}R`);
				break;
			}
		}

		function pushReply(replies, value) {
			if (replies.length >= maxRepliesPerFeed || automaticRepliesRemaining <= 0) return false;
			replies.push(value);
			automaticRepliesRemaining -= 1;
			return true;
		}

		function hardReset() {
			primary = createBuffer(currentColumns, currentRows);
			alternate = createBuffer(currentColumns, currentRows);
			active = primary;
			alternateActive = false;
			scrollback = [];
			attributes = defaultAttributes();
			insertMode = false; originMode = false; autoWrap = true; applicationCursor = false; bracketedPaste = false; cursorVisible = true;
		}

		function handleEscape(character) {
			switch (character) {
			case "7": active.savedRow = active.cursorRow; active.savedColumn = active.cursorColumn; parserState = "ground"; break;
			case "8": active.cursorRow = clamp(active.savedRow, 0, currentRows - 1); active.cursorColumn = clamp(active.savedColumn, 0, currentColumns - 1); active.pendingWrap = false; parserState = "ground"; break;
			case "D": index(); parserState = "ground"; break;
			case "E": index(); carriageReturn(); parserState = "ground"; break;
			case "M": reverseIndex(); parserState = "ground"; break;
			case "c": hardReset(); parserState = "ground"; break;
			case "[": control = ""; parserState = "csi"; break;
			case "]": controlLength = 0; parserState = "osc"; break;
			case "P":
			case "^":
			case "_": controlLength = 0; parserState = "string"; break;
			case "(":
			case ")": charsetReturnState = "ground"; parserState = "charset"; break;
			default: parserState = "ground";
			}
		}

		function feed(text) {
			if (typeof text !== "string" || text.length > 65536) return null;
			const replies = [];
			for (const character of text) {
				const codePoint = character.codePointAt(0);
				if (parserState === "ground") {
					if (character === "\x1b") { parserState = "escape"; continue; }
					if (character === "\r") { carriageReturn(); continue; }
					if (character === "\n" || character === "\v" || character === "\f") { index(); continue; }
					if (character === "\b") { active.cursorColumn = Math.max(0, active.cursorColumn - 1); active.pendingWrap = false; continue; }
					if (character === "\t") { active.cursorColumn = Math.min(currentColumns - 1, (Math.floor(active.cursorColumn / 8) + 1) * 8); active.pendingWrap = false; continue; }
					if (codePoint < 0x20 || codePoint >= 0x7f && codePoint < 0xa0) continue;
					putCharacter(character);
				} else if (parserState === "escape") handleEscape(character);
				else if (parserState === "charset") parserState = charsetReturnState;
				else if (parserState === "csi") {
					if (codePoint >= 0x40 && codePoint <= 0x7e) { handleCSI(control, character, replies); control = ""; parserState = "ground"; }
					else if (control.length < maxCSIBytes) control += character;
					else { control = ""; parserState = "ground"; }
				} else if (parserState === "osc") {
					if (character === "\x07") parserState = "ground";
					else if (character === "\x1b") parserState = "oscEscape";
					else if (++controlLength > maxControlBytes) parserState = "discardString";
				} else if (parserState === "string") {
					if (character === "\x1b") parserState = "stringEscape";
					else if (++controlLength > maxControlBytes) parserState = "discardString";
				} else if (parserState === "oscEscape") parserState = character === "\\" ? "ground" : "osc";
				else if (parserState === "stringEscape") parserState = character === "\\" ? "ground" : "string";
				else if (parserState === "discardString") {
					if (character === "\x07") parserState = "ground";
					else if (character === "\x1b") parserState = "discardEscape";
				} else if (parserState === "discardEscape") parserState = character === "\\" ? "ground" : "discardString";
			}
			return Object.freeze(replies.slice(0, maxRepliesPerFeed));
		}

		function resize(nextColumns, nextRows) {
			if (!validSize(nextColumns, nextRows)) return false;
			function resizeBuffer(buffer) {
				for (const line of buffer.lines) {
					if (line.length > nextColumns) line.length = nextColumns;
					while (line.length < nextColumns) line.push(blankCell());
					if (line[nextColumns - 1]?.continuation) line[nextColumns - 1] = blankCell();
				}
				if (buffer.lines.length > nextRows) buffer.lines.length = nextRows;
				while (buffer.lines.length < nextRows) buffer.lines.push(blankLine(nextColumns));
				buffer.cursorRow = clamp(buffer.cursorRow, 0, nextRows - 1);
				buffer.cursorColumn = clamp(buffer.cursorColumn, 0, nextColumns - 1);
				buffer.savedRow = clamp(buffer.savedRow, 0, nextRows - 1);
				buffer.savedColumn = clamp(buffer.savedColumn, 0, nextColumns - 1);
				buffer.scrollTop = 0; buffer.scrollBottom = nextRows - 1; buffer.pendingWrap = false;
			}
			resizeBuffer(primary); resizeBuffer(alternate);
			currentColumns = nextColumns; currentRows = nextRows;
			return true;
		}

		function snapshot() {
			let styleRunsRemaining = Math.max(0, maxSnapshotRuns - currentRows * 2);
			const cursorCell = active.lines[active.cursorRow][active.cursorColumn];
			const cursorRenderColumn = cursorCell?.continuation ? Math.max(0, active.cursorColumn - 1) : active.cursorColumn;
			const lines = active.lines.map((line, row) => {
				const runs = [];
				for (let column = 0; column < currentColumns; column += 1) {
					const cell = line[column];
					if (cell.continuation) continue;
					const isCursor = cursorVisible && row === active.cursorRow && column === cursorRenderColumn;
					const previous = runs[runs.length - 1];
					const renderAttributes = styleRunsRemaining > 0 || isCursor ? cell.attributes : defaultAttributes();
					if (previous && !previous.cursor && !isCursor && sameAttributes(previous.attributes, renderAttributes)) {
						previous.text += cell.text; previous.columns += cell.width;
					} else {
						runs.push({ text: cell.text, columns: cell.width, cursor: isCursor, attributes: cloneAttributes(renderAttributes) });
						if (!isCursor && styleRunsRemaining > 0) styleRunsRemaining -= 1;
					}
				}
				return runs;
			});
			return freezeSnapshot({
				schemaVersion: 1, columns: currentColumns, rows: currentRows, alternate: alternateActive, scrollbackRows: scrollback.length,
				cursor: { row: active.cursorRow, column: active.cursorColumn, visible: cursorVisible },
				modes: { applicationCursor, bracketedPaste }, lines,
			});
		}

		function modes() {
			return Object.freeze({ applicationCursor, bracketedPaste });
		}

		return Object.freeze({ feed, resize, snapshot, modes, reset: hardReset });
	}

	function validModes(value) {
		return exactKeys(value, modeKeys) && typeof value.applicationCursor === "boolean" && typeof value.bracketedPaste === "boolean";
	}

	function encodeKey(value, modes) {
		if (!exactKeys(value, keyKeys) || typeof value.key !== "string" || value.key.length > 32 ||
			![value.alt, value.ctrl, value.meta, value.shift].every(item => typeof item === "boolean") || !validModes(modes)) return null;
		if (value.meta) return "";
		const key = value.key;
		const cursor = modes.applicationCursor;
		const fixed = {
			Enter: "\r", Backspace: "\x7f", Tab: value.shift ? "\x1b[Z" : "\t", Escape: "\x1b",
			ArrowUp: cursor ? "\x1bOA" : "\x1b[A", ArrowDown: cursor ? "\x1bOB" : "\x1b[B",
			ArrowRight: cursor ? "\x1bOC" : "\x1b[C", ArrowLeft: cursor ? "\x1bOD" : "\x1b[D",
			Home: cursor ? "\x1bOH" : "\x1b[H", End: cursor ? "\x1bOF" : "\x1b[F",
			Insert: "\x1b[2~", Delete: "\x1b[3~", PageUp: "\x1b[5~", PageDown: "\x1b[6~",
			F1: "\x1bOP", F2: "\x1bOQ", F3: "\x1bOR", F4: "\x1bOS", F5: "\x1b[15~", F6: "\x1b[17~",
			F7: "\x1b[18~", F8: "\x1b[19~", F9: "\x1b[20~", F10: "\x1b[21~", F11: "\x1b[23~", F12: "\x1b[24~",
		};
		let result = fixed[key];
		if (result === undefined && value.ctrl) {
			const upper = key.toUpperCase();
			if (upper.length === 1 && upper >= "A" && upper <= "Z") result = String.fromCharCode(upper.charCodeAt(0) - 64);
			else if (key === " " || key === "@" || key === "2") result = "\x00";
			else if (key === "[" || key === "3") result = "\x1b";
			else if (key === "\\" || key === "4") result = "\x1c";
			else if (key === "]" || key === "5") result = "\x1d";
			else if (key === "^" || key === "6") result = "\x1e";
			else if (key === "_" || key === "7") result = "\x1f";
			else if (key === "?" || key === "8") result = "\x7f";
		} else if (result === undefined && key.length > 0 && Array.from(key).length === 1 && !value.ctrl) result = key;
		if (result === undefined) return "";
		if (value.alt && result !== "") result = "\x1b" + result;
		return result;
	}

	function encodePaste(value, modes) {
		if (typeof value !== "string" || value.length === 0 || value.length > 16384 || value.includes("\x00") || !validModes(modes)) return null;
		value = value.replace(/\r\n/gu, "\n").replace(/\r/gu, "\n");
		return modes.bracketedPaste ? `\x1b[200~${value}\x1b[201~` : value;
	}

	return Object.freeze({
		create, validSize, characterWidth, encodeKey, encodePaste,
		maxScrollbackRows, maxAutomaticReplies, maxSnapshotRuns, maxCellTextLength,
	});
});
