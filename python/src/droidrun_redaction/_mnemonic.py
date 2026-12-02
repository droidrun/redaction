"""Keyed and bare BIP39 mnemonic scanner (SPEC 4.25)."""

import re
from collections.abc import Callable
from typing import Any

from ._bip39 import WORDS as BIP39_WORDS, begins_with_bip39_words, valid_bip39_checksum
from ._patterns import Range, char_test, compile_pattern, fold_lower, run_end, run_pattern, search_from
from ._placeholder import placeholder_end_at
from ._runs import closing_quote
from ._spec import ALGORITHMS

_MNEMONIC_DELIMITER = re.compile(r"[,}\];]")
_MNEMONIC_QUERY_END = re.compile(r"[&#]")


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
        while (match := search_from(label, text, position)) is not None:
            position = start = match.end()
            if match.start() and blocks_before(text[match.start() - 1]):
                continue
            if line_end < start:
                line_break = newline.search(text, start)
                line_end = line_break.start() if line_break is not None else len(text)
            seed = fold_lower(match.group(1)) in ("seed", '"seed"', "'seed'")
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
            if seed and not begins_with_bip39_words(text, start):
                continue
            limit = line_end
            if match.start() and text[match.start() - 1] in "?&":
                if query_end < start:
                    delimiter = _MNEMONIC_QUERY_END.search(text, start, line_end)
                    query_end = delimiter.start() if delimiter is not None else line_end
                limit = query_end
            quote = match.group(2)
            closing = closing_quote(text, start, quote, 0, limit) if quote is not None else None
            end = limit if closing is None else closing[0] - closing[1]
            if closing is None and (delimiter := _MNEMONIC_DELIMITER.search(text, start, end)) is not None:
                end = delimiter.start()
            if start < end and run_end(gap, text, start, end - start) < end:
                ranges.append((start, end))
                position = end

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
