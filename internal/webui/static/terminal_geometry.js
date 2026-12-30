(function (root, factory) {
	"use strict";
	const api = factory();
	if (typeof module === "object" && module.exports) module.exports = api;
	if (root) root.OpenFieldTerminalGeometry = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
	"use strict";

	const minColumns = 20;
	const maxColumns = 400;
	const minRows = 5;
	const maxRows = 200;
	const geometryKeys = Object.freeze(["columns", "rows"]);
	const measurementKeys = Object.freeze(["cellWidth", "height", "lineHeight", "paddingX", "paddingY", "width"]);
	const trackerKeys = Object.freeze(["applied", "phase", "requested", "schemaVersion"]);

	function exactKeys(value, keys) {
		return value && typeof value === "object" && !Array.isArray(value) &&
			Object.keys(value).sort().join("\n") === keys.slice().sort().join("\n");
	}

	function validGeometry(value) {
		return exactKeys(value, geometryKeys) && Number.isInteger(value.columns) && Number.isInteger(value.rows) &&
			value.columns >= minColumns && value.columns <= maxColumns && value.rows >= minRows && value.rows <= maxRows;
	}

	function freezeGeometry(value) {
		return Object.freeze({ columns: value.columns, rows: value.rows });
	}

	function sameGeometry(left, right) {
		return validGeometry(left) && validGeometry(right) && left.columns === right.columns && left.rows === right.rows;
	}

	function clamp(value, minimum, maximum) {
		return Math.max(minimum, Math.min(maximum, value));
	}

	function derive(measurement) {
		if (!exactKeys(measurement, measurementKeys) ||
			![measurement.width, measurement.height, measurement.cellWidth, measurement.lineHeight, measurement.paddingX, measurement.paddingY]
				.every(value => Number.isFinite(value) && value >= 0) || measurement.cellWidth <= 0 || measurement.lineHeight <= 0) return null;
		const usableWidth = measurement.width - measurement.paddingX;
		const usableHeight = measurement.height - measurement.paddingY;
		if (usableWidth <= 0 || usableHeight <= 0) return null;
		return freezeGeometry({
			columns: clamp(Math.floor(usableWidth / measurement.cellWidth), minColumns, maxColumns),
			rows: clamp(Math.floor(usableHeight / measurement.lineHeight), minRows, maxRows),
		});
	}

	function fallback() {
		return freezeGeometry({ columns: 100, rows: 30 });
	}

	function freezeTracker(phase, requested, applied) {
		return Object.freeze({ schemaVersion: 1, phase, requested, applied });
	}

	function createTracker() {
		return freezeTracker("closed", null, null);
	}

	function validTracker(value) {
		if (!exactKeys(value, trackerKeys) || value.schemaVersion !== 1 ||
			!["closed", "opening", "open", "resizing"].includes(value.phase)) return false;
		if (value.requested !== null && !validGeometry(value.requested)) return false;
		if (value.applied !== null && !validGeometry(value.applied)) return false;
		if (value.phase === "closed") return value.requested === null && value.applied === null;
		if (value.phase === "opening") return value.applied === null;
		if (value.phase === "open") return value.requested === null;
		return validGeometry(value.requested);
	}

	function requestOpen(tracker, geometry) {
		if (!validTracker(tracker) || tracker.phase !== "closed" || !validGeometry(geometry)) return null;
		return freezeTracker("opening", freezeGeometry(geometry), null);
	}

	function requestResume(tracker) {
		if (!validTracker(tracker) || tracker.phase !== "closed") return null;
		return freezeTracker("opening", null, null);
	}

	function acceptOpen(tracker, geometry) {
		if (!validTracker(tracker) || tracker.phase !== "opening" || !sameGeometry(tracker.requested, geometry)) return null;
		return freezeTracker("open", null, freezeGeometry(geometry));
	}

	function acceptResume(tracker) {
		if (!validTracker(tracker) || tracker.phase !== "opening" || tracker.requested !== null) return null;
		return freezeTracker("open", null, null);
	}

	function requestResize(tracker, geometry) {
		if (!validTracker(tracker) || tracker.phase !== "open" || !validGeometry(geometry) || sameGeometry(tracker.applied, geometry)) return null;
		return freezeTracker("resizing", freezeGeometry(geometry), tracker.applied);
	}

	function acceptResize(tracker, geometry) {
		if (!validTracker(tracker) || tracker.phase !== "resizing" || !sameGeometry(tracker.requested, geometry)) return null;
		return freezeTracker("open", null, freezeGeometry(geometry));
	}

	function expireResize(tracker) {
		if (!validTracker(tracker) || tracker.phase !== "resizing") return null;
		return freezeTracker("open", null, tracker.applied);
	}

	return Object.freeze({
		derive, fallback, validGeometry, sameGeometry, createTracker, validTracker,
		requestOpen, requestResume, acceptOpen, acceptResume, requestResize, acceptResize, expireResize,
	});
});
