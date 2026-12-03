"""Scanning one text (SPEC 9.1) and one object key (SPEC section 8) with the standard rules."""

import json
from collections.abc import Callable

from ._detect import Detect, Hit, detect, detect_full_rules, merge_hits, scan_floor, splice
from ._json_text import is_json_text, json_string_ranges, safe_json_ranges
from ._placeholder import build_read_placeholder
from ._spec import ALGORITHMS
from ._units import to_units

RULE_IDS = ALGORITHMS["ruleIds"]
SYNC_LIMITS = ALGORITHMS["sync"]
STRICT_LIMITS = ALGORITHMS["strict"]
FULL_LIMITS = ALGORITHMS["full"]


def scan_units(units: str, options: Detect, full: tuple[Hit, ...] | list[Hit] = ()) -> tuple[str, list[Hit]]:
    """The unit string with its secrets replaced, and the hits (no length cap here)."""
    if len(units) < scan_floor(options):
        return units, []
    strings = json_string_ranges(units)
    hits = detect(units, options, full, string_ranges=strings)
    if not hits:
        return units, hits
    redacted = splice(units, hits)
    if strings is None or any(rule_id == RULE_IDS["sizeLimit"] for rule_id, _, _ in hits) or is_json_text(redacted):
        return redacted, hits
    hits = detect(units, options, full, string_ranges=strings, keyed_only=True)
    if len(hits) == 1 and hits[0][1:] == (0, len(units)):
        return json.dumps(splice(units, hits)), hits
    if safe_json_ranges(units, strings, [(start, end) for _, start, end in hits]):
        return splice(units, hits, lambda placeholder: json.dumps(placeholder)[1:-1]), hits
    rule_id = RULE_IDS["error"]
    return json.dumps(build_read_placeholder(rule_id)), [(rule_id, 0, len(units))]


def tally(counts: dict[str, int], hits: list[Hit]) -> None:
    """Add one to the count of each hit's rule (ranges are dropped here: they reveal lengths)."""
    for rule_id, _start, _end in hits:
        counts[rule_id] = counts.get(rule_id, 0) + 1


def oversize_text(length: int) -> tuple[str, list[Hit]]:
    """What a text of `length` units over the cap becomes (SPEC 9.1): the size-limit placeholder."""
    rule_id = RULE_IDS["sizeLimit"]
    return build_read_placeholder(rule_id), [(rule_id, 0, length)]


Scan = Callable[[str, Detect], tuple[str, list[Hit], str | None]]


def scan_standard(units: str, options: Detect) -> tuple[str, list[Hit], str | None]:
    """`scan_units` in the shape of the full-tier scans: no error class."""
    text, hits = scan_units(units, options)
    return text, hits, None


def scan_capped(
    text: str, limit: int | None, scan: Scan, options: Detect
) -> tuple[str, list[Hit], str | None]:
    """SPEC 9.1: a text over `limit` UTF-16 units (None: no limit) is replaced whole, else `scan` runs.

    A text has at least as many units as characters, so a text over the limit by characters is over it by
    units: it is replaced without being converted. Any other text is converted, and its units are checked.
    """
    if limit is not None and len(text) > limit:
        placeholder, hits = oversize_text(len(text))
        return placeholder, hits, None
    units = to_units(text)
    if limit is not None and len(units) > limit:
        placeholder, hits = oversize_text(len(units))
        return placeholder, hits, None
    return scan(units, options)


def redact_key(key_units: str, scan: Scan, options: Detect) -> tuple[str, list[Hit], str | None]:
    """The key with its secrets replaced by `scan` (a key over `maxKeyChars` is left as it is), the hits, and
    the class of the scan's failure."""
    if is_overlong_key(key_units):
        return key_units, [], None
    return scan(key_units, options)


def is_overlong_key(key_units: str) -> bool:
    return len(key_units) > SYNC_LIMITS["maxKeyChars"]


def _window_hits(units: str) -> list[Hit]:
    """The full-tier rules over `units` (already capped), in overlapping windows when longer than one."""
    window = FULL_LIMITS["scanWindow"]
    if len(units) <= window:
        return detect_full_rules(units)
    stride = window - FULL_LIMITS["scanOverlap"]
    found: list[Hit] = []
    offset = 0
    while offset < len(units):
        window_end = min(offset + window, len(units))
        for rule_id, start, end in detect_full_rules(units[offset:window_end]):
            found.append((rule_id, start + offset, end + offset))
        if window_end >= len(units):
            break
        offset += stride
    return merge_hits(found)


def _error_text() -> tuple[str, list[Hit]]:
    rule_id = RULE_IDS["error"]
    return build_read_placeholder(rule_id), [(rule_id, 0, 0)]


def scan_full_compat(units: str, options: Detect) -> tuple[str, list[Hit], str | None]:
    """SPEC 9.4 `compat`: a failure of the full-tier rules falls back to the standard rules, and if those fail
    too the text is replaced by `[REDACTED:error]`. The third item is the class of the full rules' failure
    (None when they did not fail): the result is then the standard rules', or the error placeholder."""
    try:
        if len(units) < scan_floor(options):
            return units, [], None
        text, hits = scan_units(units, options, _window_hits(units[:FULL_LIMITS["scanCap"]]))
        return text, hits, None
    except Exception as failure:
        error = type(failure).__name__
    try:
        text, hits = scan_units(units, options)
    except Exception:
        return (*_error_text(), error)
    return text, hits, error


def scan_full_strict(units: str, options: Detect) -> tuple[str, list[Hit], str | None]:
    """SPEC 9.4 `strict`: no fallback and no unscanned rest. A failure replaces the whole text; the units
    beyond the scan cap become `[REDACTED:size-limit]` (merged with any hit they touch)."""
    try:
        cap = FULL_LIMITS["scanCap"]
        if len(units) < scan_floor(options):
            return units, [], None
        full = _window_hits(units[:cap])
        if len(units) > cap:
            hits = detect(units, options, full, string_ranges=json_string_ranges(units))
            hits = merge_hits([*hits, (RULE_IDS["sizeLimit"], cap, len(units))])
            return splice(units, hits), hits, None
        text, hits = scan_units(units, options, full)
        return text, hits, None
    except Exception as error:
        return (*_error_text(), type(error).__name__)
