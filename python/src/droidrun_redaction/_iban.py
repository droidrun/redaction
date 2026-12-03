"""IBAN shape and checksum scanner (SPEC 4.24)."""

from collections.abc import Callable
from typing import Any

from ._patterns import Range, compile_pattern
from ._runs import is_ascii_letter
from ._spec import ALGORITHMS

IbanScanner = Callable[[str], list[tuple[Range, bool]]]


def prepare_iban(rule: dict[str, Any]) -> IbanScanner:
    """Return country-length shapes and whether each passes mod-97 (SPEC 4.24)."""
    lead = compile_pattern(rule["pattern"])
    lengths = ALGORITHMS["ibanLengths"]

    def scan(text: str) -> list[tuple[Range, bool]]:
        shapes: list[tuple[Range, bool]] = []
        position = 0
        while (match := lead.search(text, position)) is not None:
            start, end = match.span()
            position = end
            if start and text[start - 1] in ("-", "."):
                continue
            compact = match.group().upper()
            length = lengths.get(compact[:2])
            if length is None:
                continue
            separator = text[end : end + 1]
            grouped = separator in (" ", "-")
            while len(compact) < length:
                if grouped and len(compact) % 4 == 0:
                    if text[end : end + 1] != separator:
                        break
                    end += 1
                if end >= len(text):
                    break
                unit = text[end]
                if not (is_ascii_letter(unit) or "0" <= unit <= "9"):
                    break
                compact += unit.upper()
                end += 1
            if len(compact) != length:
                continue
            if end < len(text) and (is_ascii_letter(text[end]) or "0" <= text[end] <= "9" or text[end] == "_"):
                continue
            check = int(compact[2:4])
            remainder = 0
            for unit in compact[4:] + compact[:4]:
                code = ord(unit)
                remainder = (100 * remainder + code - 55 if code >= 65 else 10 * remainder + code - 48) % 97
            valid = 2 <= check <= 98 and remainder == 1
            shapes.append(((start, end), valid))
        return shapes

    return scan
