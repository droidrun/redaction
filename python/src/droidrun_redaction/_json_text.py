"""JSON syntax and string content ranges for text redaction (SPEC 9.1/9.4)."""

import json
import re

from ._base64_json import is_json_container
from ._patterns import Range

_ESCAPE = re.compile(r'\\(?:u[0-9a-fA-F]{4}|.)')
_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null')
_JSON_START = re.compile(r'[ \t\r\n]*[\[{"0-9tfn-]')
_KEY_DELIMITER = re.compile(r'[ \t\r\n]*:')


def _reject_constant(value: str) -> None:
    raise ValueError("Not a JSON literal")


def is_json_text(text: str) -> bool:
    try:
        # The value is not needed; bypass Python's integer digit limit for valid JSON numbers.
        json.loads(text, parse_int=lambda _: None, parse_constant=_reject_constant)
    except RecursionError:
        # Deep containers are valid JSON. Non-ASCII UTF-8 bytes stay non-structural, even for lone surrogates.
        return is_json_container(text.encode("utf-8", "surrogatepass"))
    except ValueError:
        return False
    return True


def json_tokens(text: str) -> list[Range] | None:
    """String and scalar token ranges for a complete JSON text, or None for raw text."""
    if not _JSON_START.match(text) or not is_json_text(text):
        return None
    return [token.span() for token in _TOKEN.finditer(text)]


def json_mnemonic_positions(text: str, tokens: list[Range]) -> tuple[set[int], set[int], set[int]]:
    """Opening key quotes, closing string quotes and bare boolean starts."""
    keys, closes, booleans = set(), set(), set()
    for left, right in tokens:
        if text[left] == '"':
            closes.add(right - 1)
            if _KEY_DELIMITER.match(text, right):
                keys.add(left)
        elif text[left] in "tf":
            booleans.add(left)
    return keys, closes, booleans


def json_scalar_hits(text: str, ranges: list[Range], tokens: list[Range]) -> set[int] | None:
    """Return starts of hits on whole scalars, or None if any hit is unsafe."""
    ordered = iter(tokens)
    token = next(ordered, None)
    escapes = _ESCAPE.finditer(text)
    escape = next(escapes, None)
    scalars: set[int] = set()
    for left, right in ranges:
        while token is not None and token[1] <= left:
            token = next(ordered, None)
        if token is None:
            return None
        if text[token[0]] != '"':
            if (left, right) != token:
                return None
            scalars.add(left)
            continue
        if left <= token[0] or right >= token[1]:
            return None
        for endpoint in (left, right):
            while escape is not None and escape.end() <= endpoint:
                escape = next(escapes, None)
            if escape is not None and escape.start() < endpoint:
                return None
    return scalars
