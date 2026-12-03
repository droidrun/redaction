"""Keyed and bare BIP39 mnemonic scanner (SPEC 4.25)."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ._bip39 import LIST_GAP, SEED_PREFIX_WORDS, WORDS as BIP39_WORDS, bip39_prefix, valid_bip39_checksum
from ._patterns import Range, char_test, compile_pattern, fold_lower, run_end, run_pattern, search_from
from ._placeholder import placeholder_end_at
from ._runs import closing_quote
from ._spec import ALGORITHMS

_VALUE_STOPS = ",}];"
_MNEMONIC_QUERY_END = re.compile(r"[&#]")
_FIRST_BARE_STOP = compile_pattern(r"{{MNEMONIC_LIST_GAP}}|[{}]")
_BARE_STOP = compile_pattern(r"{{MNEMONIC_LIST_GAP}}|[{}:=]")
_PATH_STOP = compile_pattern(r"{{MNEMONIC_LIST_GAP}}|[.{}:=]")
_TERMINAL_PUNCTUATION = re.compile(r"[.!?)…]+")
_STRING_SYNTAX = re.compile(r"""\\+["']?|["'\r\n\u2028\u2029]""")
_ASCII_TOKEN_UNIT = re.compile(r"[A-Za-z0-9_]")
_QUOTES = "\"'"


@dataclass(slots=True)
class _StringFrame:
    key: int
    end: int


def _enclosing_strings(text: str, label: re.Pattern[str]) -> dict[int, _StringFrame]:
    """Record each label's enclosing quote frame before applying that quote event."""
    bounds: dict[int, _StringFrame] = {}
    stack: list[_StringFrame] = []
    active: dict[int, _StringFrame] = {}
    labels = label.finditer(text)
    match = next(labels, None)
    if match is None:
        return bounds
    for event in _STRING_SYNTAX.finditer(text):
        start, end = event.span()
        quote = text[end - 1]
        if quote == "\\":
            continue  # A slash run without a following quote is not a syntax event.
        while match is not None and match.start() < end:
            if stack:
                bounds[match.start()] = stack[-1]
            match = next(labels, None)
        if quote in _QUOTES:
            slashes = end - start - 1
            layer = 0
            while slashes % 2:
                layer += 1
                slashes //= 2
            key = 2 * layer + (quote == "'")
            closing = active.get(key)
            if closing is None:
                apostrophe = quote == "'" and start > 0 and _ASCII_TOKEN_UNIT.fullmatch(text, start - 1, start) is not None
                if not apostrophe and (not stack or key // 2 >= stack[-1].key // 2):
                    frame = _StringFrame(key, len(text))
                    stack.append(frame)
                    active[key] = frame
        else:
            closing = None
        if quote not in _QUOTES or closing is not None:
            while stack:
                frame = stack.pop()
                frame.end = start
                del active[frame.key]
                if frame is closing:
                    break
        if match is None and not stack:
            break
    return bounds


def _field_path_end(text: str, at: int, limit: int, space: re.Pattern[str]) -> int:
    """Probe one bare, quoted or structured key and return the furthest checked offset."""
    def atom(start: int) -> int:
        if start >= limit:
            return start
        if text[start] in _QUOTES:
            close = closing_quote(text, start + 1, text[start], 0, limit)
            return close[0] + 1 if close is not None else start
        stop = _PATH_STOP.search(text, start, limit)
        return stop.start() if stop is not None else limit

    end = atom(at)
    depth = 0
    while end < limit:
        if text[end] == "[":
            depth += 1
            end = atom(run_end(space, text, end + 1, limit - end - 1))
        elif text[end] == ".":
            end = atom(end + 1)
        elif depth:
            close = run_end(space, text, end, limit - end)
            if close == limit or text[close] != "]":
                break
            depth -= 1
            end = close + 1
        else:
            break
    return end


def _keyed_ranges(
    text: str, value: Range, initial_quote: str | None, json_key: bool, seed: bool, space: re.Pattern[str]
) -> list[Range]:
    """Scan complete items, never interpreting punctuation inside a quoted item as syntax."""
    start, limit = value
    if seed:
        # Reject impossible seeds before looking for a value end; they may repeat on one long line.
        prefix_start = run_end(LIST_GAP, text, start, limit - start)
        _, words = bip39_prefix(text, prefix_start, limit, SEED_PREFIX_WORDS)
        if words < SEED_PREFIX_WORDS:
            return []
    json_array = json_key and initial_quote is None and text[start : start + 1] == "["
    parts: list[Range] = []
    depth = max_depth = 0
    count = 0
    at = end = start
    list_punctuation = False
    ordinary = False
    checked_through = start
    last_quote = None
    while at < limit:
        unit = text[at]
        first_quote = at == start and initial_quote is not None
        if not first_quote and unit in " \t":
            at = run_end(space, text, at, limit - at)
            continue
        quote = initial_quote if first_quote else unit if unit in _QUOTES else None
        if not first_quote and quote is not None and at > start and text[at - 1] == "\\":
            slash = at - 1
            while slash > start and text[slash - 1] == "\\":
                slash -= 1
            if (at - slash) % 2:
                break
        if at > start and at >= checked_through and unit not in ",;]":
            checked_through = _field_path_end(text, at, limit, space)
            operator = run_end(space, text, checked_through, limit - checked_through)
            if checked_through > at and operator < limit and text[operator] in ":=":
                break
        if not first_quote and unit in ",;[]":
            if ordinary or (unit == "]" and depth == 0):
                break
            list_punctuation = True
            at += 1
            if unit == "[":
                depth += 1
                max_depth = max(max_depth, depth)
            elif unit == "]":
                depth -= 1
                if depth == 0:
                    end = at
                    if json_array:
                        break
            continue

        first_value = at == start
        if json_array and quote != '"':
            break
        if quote is None and initial_quote is not None and len(parts) == 1 and not list_punctuation:
            break
        left = at + 1 if quote is not None and not first_quote else at
        if quote is not None:
            close = closing_quote(text, left, quote, 0, limit)
            if close is None:
                if not first_quote:
                    break
                initial_quote = None  # Retry the unclosed initial contents as ordinary text.
                continue
            right = close[0] - close[1]
            next_at = close[0] + 1
        else:
            stop = (_FIRST_BARE_STOP if first_value else _BARE_STOP).search(text, left, limit)
            right = next_at = stop.start() if stop is not None else limit
            if right == left:
                break

        prefix_end, words = bip39_prefix(text, left, right)
        terminal = quote is None and words > 0 and _TERMINAL_PUNCTUATION.fullmatch(text, prefix_end, right) is not None
        if terminal:
            next_at = right = prefix_end
        if prefix_end != right or not words:
            if not first_quote and (list_punctuation or initial_quote is not None or (quote is not None and not ordinary)):
                break
            if run_end(space, text, left, right - left) == right:
                break
            ordinary = True
        parts.append((left, right))
        count += words
        last_quote = quote
        end = at = next_at
        if terminal or (first_quote and (ordinary or json_key)):
            break

    if not parts or (seed and count < SEED_PREFIX_WORDS):
        return []
    if json_array:
        if depth == 0 and max_depth == 1:
            return [(parts[0][0], parts[-1][1])]
        return parts
    if depth:
        return parts  # Keep unmatched brackets.
    if initial_quote is None:
        return [(start, end)]
    if last_quote == initial_quote and text[end - 1] == initial_quote:
        return [(start, parts[-1][1])]
    return parts


def prepare_mnemonic(rule: dict[str, Any]) -> Callable[[str, tuple[Range, ...]], list[Range]]:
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

    def scan(text: str, selected: tuple[Range, ...]) -> list[Range]:
        ranges: list[Range] = []
        line_end = -1
        query_end = -1
        next_selected = 0
        position = 0
        enclosing = _enclosing_strings(text, label)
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
                    delimiter = _MNEMONIC_QUERY_END.search(text, start, line_end)
                    query_end = delimiter.start() if delimiter is not None else line_end
                limit = query_end
            if (frame := enclosing.get(match.start())) is not None:
                limit = min(limit, frame.end)
            quote = match.group(2)
            assignment = text[match.end(1) : value_start].lstrip(" \t")
            json_key = key.startswith('"') and assignment.startswith(":") and not assignment.startswith(":=") and (
                quote == '"' or (quote is None and text[value_start : value_start + 1] == "[")
            )
            found = _keyed_ranges(text, (start, limit), quote, json_key, seed, gap)
            if found:
                ranges.extend(found)
                position = found[-1][1]

        if len(text) < min_phrase:
            return ranges
        if selected or ranges:
            parts: list[str] = []
            cursor = 0
            for start, end in sorted((*selected, *ranges)):
                if end <= cursor:
                    continue
                start = max(start, cursor)
                parts.extend((text[cursor:start], "\0" * (end - start)))
                cursor = end
            parts.append(text[cursor:])
            text = "".join(parts)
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
