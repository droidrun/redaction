"""Keyed and bare BIP39 mnemonic scanner (SPEC 4.25)."""

import re
from collections.abc import Callable
from heapq import merge
from typing import Any

from ._bip39 import SEED_PREFIX_WORDS, WORDS as BIP39_WORDS, valid_bip39_checksum
from ._letters import code_point_at, is_letter, passes_letter_guard
from ._patterns import Range, char_test, compile_pattern, fold_lower, run_end, run_pattern, search_from
from ._placeholder import placeholder_end_at
from ._spec import ALGORITHMS

_VALUE_STOPS = ",}];\"'"
_QUERY_END = re.compile(r"[&#]")
_JSON_NON_STRING = re.compile(r"[0-9{\-]|(?:true|false|null)(?=[ \t\r\n,}\]]|$)")
_QUOTES = ('"', "'")
_SPACE = run_pattern(r"[ \t]")
_SLASHES = run_pattern(r"[\\]")
_TERMINAL_PUNCTUATION = run_pattern(r"[.!?)…]")
_ASSIGNMENT_GAP = run_pattern(r"[ \t\r\n\u2028\u2029\"'\].!?]")
_IS_LIST_GAP = char_test("{{MNEMONIC_LIST_GAP}}")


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
    """Stop before the run of backslashes preceding an unescaped closer."""
    slash = start
    for at in range(start, limit):
        unit = text[at]
        if (at - slash) % 2 == 0 and (unit == '"' or (unit == quote and not _inner_apostrophe(text, at))):
            return slash
        if unit != "\\":
            slash = at + 1
    return limit


def _followed_by_assignment(text: str, end: int) -> bool:
    at = run_end(_ASSIGNMENT_GAP, text, end)
    return at < len(text) and text[at] in ":="


def _clean_word_end(text: str, end: int, limit: int) -> bool:
    # Sentence punctuation is allowed only if it does not introduce an attached suffix.
    at = run_end(_TERMINAL_PUNCTUATION, text, end, limit - end)
    if at == limit:
        return True
    unit = text[at:at + 1]
    if unit == "\\":
        delimiter = run_end(_SLASHES, text, at, limit - at)
        if text[delimiter:delimiter + 1] in _QUOTES:
            return True
    return unit in ("]", "}", *_QUOTES) or _plain_end(text, at, limit) > at


def _scan_items(
    text: str, start: int, limit: int, parts: list[Range], label: re.Pattern[str], *, inside_quote: bool = False,
    bare_only: bool = False,
) -> None:
    """Accept only complete BIP39 items; roll back all words of a rejected quoted item."""
    at = start
    while at < limit:
        gap_start = at
        at = _plain_end(text, at, limit)
        if at == limit:
            break
        quote = text[at]
        if bare_only and quote in ('[', ']', *_QUOTES):
            break
        if quote in "[]":
            at += 1
            continue
        if quote not in _QUOTES:
            end = _word_end(text, at, limit)
            word = text[at:end]
            if (
                fold_lower(word) not in BIP39_WORDS
                or (not inside_quote and word in ("true", "false")
                    and gap_start > 0 and text[gap_start - 1] in '"[]')
                or not _clean_word_end(text, end, limit) or _followed_by_assignment(text, end)
                or label.match(text, at)
            ):
                break
            parts.append((at, end))
            at = end
            continue
        if at == gap_start and not (at == start and not parts) and text[at - 1] != "[":
            # An adjacent double quote can close the JSON string carrying the label.
            if quote == '"':
                break
            at += 1
            continue
        before = len(parts)
        word = _plain_end(text, at + 1, limit)
        while word < limit and text[word] != quote:
            end = _word_end(text, word, limit)
            if fold_lower(text[word:end]) not in BIP39_WORDS:
                break
            parts.append((word, end))
            word = _plain_end(text, end, limit)
        if (
            len(parts) == before or word == limit or text[word] != quote
            or (word + 1 < len(text) and (is_letter(code_point_at(text, word + 1)) or text[word + 1] in "0123456789_"))
            or _followed_by_assignment(text, word + 1)
        ):
            del parts[before:]
            break
        at = word + 1


def _ordinary_end(text: str, start: int, limit: int, label: re.Pattern[str]) -> int:
    """Read an ordinary value (such as a URL or backup name) for a named label."""
    at = end = start
    while at < limit:
        atom = at
        if atom != start and label.match(text, atom):
            break
        while at < limit:
            unit = text[at]
            if unit in ' \t,;{}[]"\\' or (unit == "'" and not _inner_apostrophe(text, at)):
                break
            if atom != start and unit in ":=":
                break
            at += 1
        if at == atom or (atom != start and (text[at:at + 1] == "[" or _followed_by_assignment(text, at))):
            break
        end = at
        at = run_end(_SPACE, text, at, limit - at)
    return end


def prepare_mnemonic(rule: dict[str, Any]) -> Callable[..., list[Range]]:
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

    def scan(
        text: str, selected: tuple[Range, ...], string_ranges: list[Range] | None = None, keyed_only: bool = False,
    ) -> list[Range]:
        ranges: list[Range] = []
        line_end = -1
        query_end = -1
        next_selected = 0
        next_string = 0
        position = 0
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
            if start != value_start and (start == len(text) or text[start] in _VALUE_STOPS):
                continue
            limit = line_end
            if match.start() and text[match.start() - 1] in "?&":
                if query_end < start:
                    delimiter = _QUERY_END.search(text, start, line_end)
                    query_end = delimiter.start() if delimiter is not None else line_end
                limit = query_end
            quote = match.group(2)
            assignment = text[match.end(1):value_start].lstrip(" \t")
            json_key = key.startswith('"') and assignment.startswith(":") and not assignment.startswith(":=")
            if string_ranges is not None:
                while next_string < len(string_ranges) and string_ranges[next_string][1] <= match.start():
                    next_string += 1
                if next_string < len(string_ranges):
                    left, right = string_ranges[next_string]
                    if left <= match.start():
                        limit = min(limit, right)
                        if start >= limit:
                            continue
            elif (
                match.start() > 0 and text[match.start() - 1] == '"' and key[0] not in _QUOTES
                and (match.start() < 2 or text[match.start() - 2] != "\\")
            ):
                limit = _initial_quote_end(text, match.start(), limit, '"')
                if start >= limit:
                    continue
            parts: list[Range] = []
            extra_words = 0
            if quote is not None:
                close = _initial_quote_end(text, start, limit, quote)
                delimiter = run_end(_SLASHES, text, close, limit - close)
                closed = delimiter < limit and text[delimiter] == quote
                if seed or not closed:
                    _scan_items(text, start, close, parts, label, inside_quote=True)
                if closed and (bool(parts) if seed else run_end(_SPACE, text, start, close - start) < close):
                    if seed:
                        extra_words = len(parts) - 1
                    parts[:] = [(start, close)]
                    if not keyed_only and not (json_key and quote == '"'):
                        _scan_items(text, delimiter + 1, limit, parts, label)
                elif not seed and not closed and not parts:
                    end = _ordinary_end(text, start, close, label)
                    if end > start:
                        parts.append((start, end))
            else:
                # Keep raw JSON scalars/objects, but accept legacy pseudo-JSON bare lists.
                if json_key and _JSON_NON_STRING.match(text, start, start + 6):
                    continue
                if (
                    not seed and not _IS_LIST_GAP(text[start:start + 1])
                    and fold_lower(text[start:_word_end(text, start, limit)]) not in BIP39_WORDS
                ):
                    end = _ordinary_end(text, start, limit, label)
                    if end > start:
                        parts.append((start, end))
                if not keyed_only or not parts:
                    _scan_items(text, parts[-1][1] if parts else start, limit, parts, label, bare_only=keyed_only)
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
