"""Pinned Unicode letters and the letter guard (SPEC 4.25 and 5.6).

The letters are the Unicode 15.0.0 categories Lu, Ll, Lt, Lm and Lo as the table of `algorithms.json`
(never `unicodedata`, whose Unicode version is the interpreter's).
"""

from bisect import bisect_right

from ._spec import ALGORITHMS

_HEX = 16
_ASTRAL_BASE = 0x10000
_SURROGATE_BITS = 10


def _parse_ranges(encoded: str) -> tuple[list[int], list[int]]:
    lows: list[int] = []
    highs: list[int] = []
    for item in encoded.split(","):
        low, _, high = item.partition("-")
        lows.append(int(low, _HEX))
        highs.append(int(high or low, _HEX))
    return lows, highs


_LOWS, _HIGHS = _parse_ranges(ALGORITHMS["letters"]["ranges"])


def is_letter(code_point: int) -> bool:
    """True when the code point is in the table (binary search over the sorted ranges)."""
    index = bisect_right(_LOWS, code_point) - 1
    return index >= 0 and code_point <= _HIGHS[index]


def code_point_at(units: str, at: int) -> int:
    """The code point starting at `at`; a lone surrogate is itself."""
    lead = ord(units[at])
    if 0xD800 <= lead <= 0xDBFF and at + 1 < len(units):
        trail = ord(units[at + 1])
        if 0xDC00 <= trail <= 0xDFFF:
            return _ASTRAL_BASE + ((lead - 0xD800) << _SURROGATE_BITS) + (trail - 0xDC00)
    return lead


def passes_letter_guard(units: str, start: int) -> bool:
    """False (the start is refused) when the code point before `start` is a letter."""
    if start == 0:
        return True
    at = start - 1
    if at > 0 and "\udc00" <= units[at] <= "\udfff" and "\ud800" <= units[at - 1] <= "\udbff":
        return not is_letter(code_point_at(units, at - 1))
    return not is_letter(ord(units[at]))
