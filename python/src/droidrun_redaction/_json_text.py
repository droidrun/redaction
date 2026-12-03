"""JSON syntax and string content ranges for text redaction (SPEC 9.1/9.4)."""

import json
import re

from ._base64_json import is_json_container
from ._patterns import Range

_STRING_SYNTAX = re.compile(r'\\(?:u[0-9a-fA-F]{4}|.)|"')
_ESCAPE = re.compile(r'\\(?:u[0-9a-fA-F]{4}|.)')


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


def json_string_ranges(text: str) -> list[Range] | None:
    """The string interiors of valid JSON, in UTF-16 offsets; None if not JSON."""
    at = 0
    while at < len(text) and text[at] in " \t\r\n":
        at += 1
    if at == len(text) or text[at] not in '{["-0123456789tfn' or not is_json_text(text):
        return None
    strings: list[Range] = []
    start = -1
    for event in _STRING_SYNTAX.finditer(text):
        if text[event.start()] != '"':
            continue
        if start < 0:
            start = event.end()
        else:
            strings.append((start, event.start()))
            start = -1
    return strings


def safe_json_ranges(text: str, strings: list[Range], ranges: list[Range]) -> bool:
    """Check ordered retry ranges against string interiors and complete escapes."""
    next_string = 0
    escapes = _ESCAPE.finditer(text)
    escape = next(escapes, None)
    for left, right in ranges:
        while next_string < len(strings) and strings[next_string][1] < left:
            next_string += 1
        if next_string == len(strings) or not strings[next_string][0] <= left <= right <= strings[next_string][1]:
            return False
        for endpoint in (left, right):
            while escape is not None and escape.end() <= endpoint:
                escape = next(escapes, None)
            if escape is not None and escape.start() < endpoint:
                return False
    return True
