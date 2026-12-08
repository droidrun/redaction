"""Keyed and bare BIP39 mnemonic scanner (SPEC 4.25)."""

import re
from collections.abc import Callable
from heapq import merge
from typing import Any

from ._bip39 import SEED_PREFIX_WORDS, WORDS as BIP39_WORDS, valid_bip39_checksum
from ._json_text import JsonText, json_mnemonic_positions, label_value_end
from ._letters import code_point_at, is_letter, passes_letter_guard
from ._patterns import Range, char_test, compile_pattern, fold_lower, run_end, run_pattern, search_from
from ._placeholder import placeholder_end_at
from ._spec import ALGORITHMS

_QUERY_END = re.compile(r"[&#]")
_JSON_NON_STRING = re.compile(r"[0-9{\-]|null(?=[ \t\r\n,}\]]|$)")
_SPACE = run_pattern(r"[ \t]")
_ASSIGNMENT_GAP = run_pattern(r"[ \t\r\n\u2028\u2029\"'\\\].!?]")
_STRUCTURAL_GAPS = "\"'\\[](){}"
_PUNCTUATION = ".!?…"
_KEY_TAIL = re.compile(r'''(?:[-.][\w-]+|\."[^"\r\n]*"|["'\]]?\[(?:[^\[\]\r\n]|\[[^\]\r\n]*\])*\])*[ \t\r\n\u2028\u2029"'\\\].!?]*[:=]''')
_QUOTED_KEYS = {
    '"': re.compile(r'''(?:[^"\\\r\n\u2028\u2029]|\\(?:"(?![ \t]*[,;])|[^"\r\n]))*?\\*"[ \t\r\n\u2028\u2029]*[:=]'''),
    "'": re.compile(r'''(?:[^'"\\\r\n\u2028\u2029]|\\(?:'(?![ \t]*[,;])|[^'"\r\n]))*?\\*'[ \t\r\n\u2028\u2029]*[:=]'''),
}
# Whole JSON keys are exact; raw-text key heuristics have a fixed window per candidate.
_KEY_LOOKAHEAD = 256


def _plain_end(text: str, start: int, limit: int) -> int:
    at = start
    while at < limit:
        unit = text[at]
        if unit in " \t,;":
            at += 1
        elif unit == "\\" and at + 1 < limit and text[at + 1] in "tnr":
            at += 2
        else:
            break
    return at


def _inner_apostrophe(text: str, at: int) -> bool:
    return (
        text[at] == "'" and not passes_letter_guard(text, at)
        and at + 1 < len(text) and is_letter(code_point_at(text, at + 1))
    )


def _word_end(text: str, start: int, limit: int) -> int:
    at = start
    while at < limit:
        code = code_point_at(text, at)
        if not is_letter(code):
            break
        at += 2 if code > 0xFFFF else 1
        if at + 1 < limit and text[at] == "'" and is_letter(code_point_at(text, at + 1)):
            at += 1
    return at


def _initial_quote_end(text: str, start: int, limit: int, quote: str) -> int:
    at = start
    while at < limit:
        unit = text[at]
        if unit == "\\":
            at += 2
            continue
        if unit == '"' or (unit == quote and not _inner_apostrophe(text, at)):
            return at
        at += 1
    return limit


def _followed_by_assignment(text: str, end: int) -> bool:
    at = run_end(_ASSIGNMENT_GAP, text, end)
    return at < len(text) and text[at] in ":="


def _scan_words(
    text: str, start: int, limit: int, parts: list[Range], label: re.Pattern[str], keys: set[int], booleans: set[int],
) -> None:
    at = start
    while at < limit:
        prior = text[at - 1] if at else ""
        at = _plain_end(text, at, limit)
        while at < limit and text[at] in _STRUCTURAL_GAPS:
            if at in keys:
                return
            prior = text[at]
            at = _plain_end(text, at + 1, limit)
        if at >= limit or at in booleans or label.match(text, at):
            break
        end = _word_end(text, at, limit)
        word = text[at:end]
        if fold_lower(word) not in BIP39_WORDS:
            break
        following = text[end:end + 1]
        quoted_key = _QUOTED_KEYS.get(prior)
        if (
            (end < limit and following not in _STRUCTURAL_GAPS + _PUNCTUATION and _plain_end(text, end, limit) == end)
            or (following == "." and end + 1 < len(text)
                and (is_letter(code_point_at(text, end + 1)) or text[end + 1] in "0123456789_"))
            or _followed_by_assignment(text, end)
            or (following and following in '.-[]"\'' and _KEY_TAIL.match(text, end, end + _KEY_LOOKAHEAD))
            or (quoted_key is not None and quoted_key.match(text, at, at + _KEY_LOOKAHEAD))
        ):
            break
        parts.append((at, end))
        at = end


def _ordinary_end(text: str, start: int, limit: int, label: re.Pattern[str]) -> int:
    """Read an ordinary value (such as a URL or backup name) for a named label."""
    at = end = start
    while at < limit:
        atom = at
        if atom != start and label.match(text, atom):
            break
        while at < limit:
            unit = text[at]
            if unit in ' \t,;{}[]()"\\' or (unit == "'" and not _inner_apostrophe(text, at)):
                break
            if atom != start and unit in ":=":
                break
            at += 1
        if at == atom or (atom != start and (text[at:at + 1] == "[" or _followed_by_assignment(text, at))):
            break
        end = at
        at = run_end(_SPACE, text, at, limit - at)
    return end


def _bip39_run(text: str, start: int, limit: int, cap: int) -> tuple[int, int]:
    """Count BIP39 words from `start` (space/tab separated) up to `cap + 1`: the count and the end."""
    at = end = start
    count = 0
    while at < limit and count <= cap:
        stop = _word_end(text, at, limit)
        if stop == at or fold_lower(text[at:stop]) not in BIP39_WORDS:
            break
        count += 1
        end = stop
        at = run_end(_SPACE, text, stop, limit - stop)
        if at == stop:
            break
    return count, end


def _sentence_end(text: str, start: int, limit: int, counts: frozenset[int]) -> int:
    """End of a supported-length BIP39 run that ends a sentence, or -1 (SPEC 4.25)."""
    count, end = _bip39_run(text, start, limit, max(counts))
    mark = text[end] if end < limit else ""
    if count not in counts or not mark or mark not in ".!?":
        return -1
    after = run_end(_SPACE, text, end + 1, limit - end - 1)
    if after >= limit:
        return end
    if after == end + 1 or _word_end(text, after, limit) == after:
        return -1
    return end if _bip39_run(text, after, limit, min(counts))[0] < min(counts) else -1


def _marks_sentence(text: str, at: int, limit: int) -> bool:
    """A sentence mark right after preserved placeholders ends the value: redacted output stays stable."""
    return text[at] in ".!?" and (at + 1 >= limit or text[at + 1] in " \t")


def prepare_mnemonic(
    rule: dict[str, Any],
) -> Callable[[str, tuple[Range, ...], JsonText | None], list[Range]]:
    """Keyed mnemonic values followed by maximal same-line BIP39 runs (SPEC 4.25)."""
    label = compile_pattern(rule["label"])
    token = compile_pattern(rule["pattern"])
    newline = compile_pattern(rule["lineEnd"])
    gap = run_pattern(rule["gapClass"])
    blocks_before = char_test(rule["ignoreBeforeClass"])
    counts = frozenset(ALGORITHMS["mnemonic"]["counts"])
    min_word, max_word = min(map(len, BIP39_WORDS)), max(map(len, BIP39_WORDS))
    min_count = min(counts)
    min_phrase = min_count * (min_word + 1) - 1

    def scan(text: str, selected: tuple[Range, ...], json_text: JsonText | None) -> list[Range]:
        ranges: list[Range] = []
        line_end = -1
        query_end = -1
        next_selected = 0
        position = 0
        json_positions: tuple[set[int], set[int], set[int]] | None = None
        while (match := search_from(label, text, position)) is not None:
            position = start = match.end()
            if match.start() and blocks_before(text[match.start() - 1]):
                continue
            if line_end < start:
                line_break = newline.search(text, start)
                line_end = line_break.start() if line_break is not None else len(text)
            key = match.group(1)
            seed = fold_lower(key) in ("seed", '"seed"', "'seed'")
            value_start = start
            while True:
                next_start = placeholder_end_at(text, start)
                if seed:
                    while next_selected < len(selected) and selected[next_selected][1] <= start:
                        next_selected += 1
                    if next_selected < len(selected):
                        left, right = selected[next_selected]
                        if left == start and right <= line_end:
                            next_start = max(next_start, right)
                if next_start == -1 or next_start > line_end:
                    break
                start = next_start
            limit = line_end
            if match.start() and text[match.start() - 1] in "?&":
                if query_end < start:
                    delimiter = _QUERY_END.search(text, start, line_end)
                    query_end = delimiter.start() if delimiter is not None else line_end
                limit = query_end
            if json_text is not None:
                limit = min(limit, label_value_end(text, json_text, match.start()))
            quote = match.group(2)
            assignment = text[match.end(1):value_start].lstrip(" \t")
            json_key = key.startswith('"') and assignment.startswith(":") and not assignment.startswith(":=")
            parts: list[Range] = []
            extra_words = 0
            if start >= limit or (json_key and quote is None and _JSON_NON_STRING.match(text[start:start + 6])):
                continue
            if json_positions is None:
                json_positions = json_mnemonic_positions(text, json_text)
            keys, closes, booleans = json_positions
            if start in booleans:
                continue
            if quote is not None and value_start - 1 not in closes:
                close = _initial_quote_end(text, start, limit, quote)
                closed = text[close:close + 1] == quote
                end = close if closed else _ordinary_end(text, start, close, label)
                trimmed = end
                while trimmed > start and text[trimmed - 1] == "\\":
                    trimmed -= 1
                if seed:
                    _scan_words(text, start, trimmed, parts, label, keys, booleans)
                    extra_words = max(0, len(parts) - 1)
                    if not parts:
                        trimmed = start
                    parts.clear()
                if run_end(_SPACE, text, start, trimmed - start) < trimmed:
                    parts.append((start, trimmed))
                start = close + 1 if closed else end
            elif quote is None and not seed and text[start] not in _STRUCTURAL_GAPS and _plain_end(text, start, limit) == start:
                if start > value_start and _marks_sentence(text, start, limit):
                    continue
                sentence = _sentence_end(text, start, limit, counts)
                end = sentence if sentence >= 0 else _ordinary_end(text, start, limit, label)
                if fold_lower(text[start:_word_end(text, start, limit)]) in BIP39_WORDS:
                    while end > start and text[end - 1] in " \t" + _PUNCTUATION:
                        end -= 1
                if end > start:
                    parts.append((start, end))
                    start = end
            _scan_words(text, start, limit, parts, label, keys, booleans)
            if len(parts) + extra_words >= (SEED_PREFIX_WORDS if seed else 1):
                left, right = parts[0]
                for index in range(1, len(parts)):
                    next_start, next_end = parts[index]
                    if _plain_end(text, right, next_start) != next_start:
                        ranges.append((left, right))
                        left = next_start
                    right = next_end
                ranges.append((left, right))
                position = right

        if len(text) < min_phrase:
            return ranges
        if selected or ranges:
            masked: list[str] = []
            cursor = 0
            for start, end in merge(selected, ranges):
                if end <= cursor:
                    continue
                start = max(start, cursor)
                masked.extend((text[cursor:start], "\0" * (end - start)))
                cursor = end
            masked.append(text[cursor:])
            text = "".join(masked)
        words: list[int] = []
        spans: list[Range] = []

        def flush() -> None:
            if len(words) in counts:
                ranges.append((spans[0][0], spans[-1][1]))
            elif len(words) > min_count:
                for start in range(len(words) - min_count + 1):
                    for count in counts:
                        if start + count <= len(words) and valid_bip39_checksum(words, start, count):
                            ranges.append((spans[start][0], spans[start + count - 1][1]))
            words.clear()
            spans.clear()

        for match in token.finditer(text):
            token_start, token_end = match.span()
            index = BIP39_WORDS.get(fold_lower(match.group())) if min_word <= token_end - token_start <= max_word else None
            if spans and (index is None or run_end(gap, text, spans[-1][1], token_start - spans[-1][1]) != token_start):
                flush()
            if index is not None:
                words.append(index)
                spans.append((token_start, token_end))
        flush()
        return ranges

    return scan
