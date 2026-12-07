"""JSON syntax and string content ranges for text redaction (SPEC 9.1/9.4)."""

import json
import re
from bisect import bisect_left, bisect_right
from typing import NamedTuple

from ._base64_json import is_json_container
from ._patterns import Range

_ESCAPE = re.compile(r'\\(?:u[0-9a-fA-F]{4}|.)')
_TOKEN = re.compile(
    r'"(?:[^"\\]|\\.)*"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null|[{}\[\]]'
)
_CONTAINER_START = re.compile(r"[ \t\r\n]*[{\[]")
_JSON_START = re.compile(r'[ \t\r\n]*[\[{"0-9tfn-]')
_KEY_DELIMITER = re.compile(r'[ \t\r\n]*:')
_KEY_COLON = re.compile(r"[ \t\r\n]*:[ \t\r\n]*")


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


class JsonText(NamedTuple):
    """The string and scalar tokens of a whole JSON text, and where each `{` or `[` ends."""

    tokens: list[Range]
    containers: dict[int, int]


def json_tokens(text: str) -> JsonText | None:
    """Token ranges for a complete JSON text, or None for raw text."""
    if not _JSON_START.match(text) or not is_json_text(text):
        return None
    tokens: list[Range] = []
    containers: dict[int, int] = {}
    open_at: list[int] = []
    for token in _TOKEN.finditer(text):
        start, end = token.span()
        if text[start] in "{[":
            open_at.append(start)
        elif text[start] in "}]":
            containers[open_at.pop()] = end
        else:
            tokens.append((start, end))
    return JsonText(tokens, containers)


def json_mnemonic_positions(text: str, json_text: JsonText | None) -> tuple[set[int], set[int], set[int]]:
    """Opening key quotes, closing string quotes and bare boolean starts."""
    keys, closes, booleans = set(), set(), set()
    for left, right in json_text.tokens if json_text else ():
        if text[left] == '"':
            closes.add(right - 1)
            if _KEY_DELIMITER.match(text, right):
                keys.add(left)
        elif text[left] in "tf":
            booleans.add(left)
    return keys, closes, booleans


def _first_token_from(tokens: list[Range], at: int) -> int:
    return bisect_left(tokens, at, key=lambda token: token[0])


def label_value_end(text: str, json_text: JsonText, at: int) -> int:
    """Where the JSON value that owns a label found at `at` ends: the string the label sits in (its content),
    or the whole value after the label's own key."""
    tokens = json_text.tokens
    index = bisect_right(tokens, at, key=lambda token: token[0]) - 1
    if index < 0 or text[tokens[index][0]] != '"' or at >= tokens[index][1]:
        return len(text)
    left, right = tokens[index]
    if at > left:
        return right - 1
    end = _key_value_end(text, json_text, right)
    return right - 1 if end is None else end


def _key_value_end(text: str, json_text: JsonText, key_end: int) -> int | None:
    """Where the value of the member whose key ends at `key_end` ends, or None if the string is not a key."""
    colon = _KEY_COLON.match(text, key_end)
    if colon is None:
        return None
    value = colon.end()
    close = json_text.containers.get(value)
    if close is not None:
        return close
    return json_text.tokens[_first_token_from(json_text.tokens, value)][1]


def _member_end(text: str, json_text: JsonText, token: Range) -> int:
    """Where the member that `token` belongs to ends: a key takes its value with it."""
    if text[token[0]] != '"':
        return token[1]
    end = _key_value_end(text, json_text, token[1])
    return token[1] if end is None else end


def _reaches_next_token(json_text: JsonText, value_end: int, end: int) -> bool:
    tokens = json_text.tokens
    index = _first_token_from(tokens, value_end)
    return index < len(tokens) and tokens[index][0] < end


def _widen_hit(
    text: str, start: int, end: int, json_text: JsonText, at: int, escapes: list[Range]
) -> tuple[int, int, bool] | None:
    """The unit a hit grows to in whole valid JSON (start, end, is string content), or None if it starts
    outside a string and spans two values. An empty result holds no value text. `at` is the first token
    that ends after `start`."""
    tokens = json_text.tokens
    if at >= len(tokens) or tokens[at][0] > start:
        return _widen_syntax(text, start, end, json_text)
    left, right = tokens[at]
    if text[left] != '"':
        if _reaches_next_token(json_text, right, end):
            return None
        return left, right, False
    first = _escape_start(escapes, max(start, left + 1))
    return first, max(first, _escape_end(escapes, min(end, right - 1))), True


def _widen_syntax(text: str, start: int, end: int, json_text: JsonText) -> tuple[int, int, bool] | None:
    """A hit that starts between tokens replaces the whole value when it starts at a `{` or `[`.
    Otherwise it may only hold syntax without a bracket that opens a value."""
    close = json_text.containers.get(start)
    if close is not None:
        return None if _reaches_next_token(json_text, close, end) else (start, close, False)
    opens_value = "{" in text[start:end] or "[" in text[start:end]
    if opens_value or _reaches_next_token(json_text, start, end):
        return None
    return start, start, True


def _split_escape(escapes: list[Range], at: int) -> Range | None:
    index = bisect_left(escapes, at, key=lambda escape: escape[0]) - 1
    if index >= 0 and escapes[index][1] > at:
        return escapes[index]
    return None


def _escape_start(escapes: list[Range], at: int) -> int:
    escape = _split_escape(escapes, at)
    return at if escape is None else escape[0]


def _escape_end(escapes: list[Range], at: int) -> int:
    escape = _split_escape(escapes, at)
    return at if escape is None else escape[1]


def swallowed_regions(
    text: str, hits: list[tuple[str, int, int]], json_text: JsonText
) -> list[Range]:
    """The stretches to scan on their own (SPEC 9.1): a hit that starts inside a string stays inside it, and
    what it ran over runs from that string's closing quote to the end of the member the hit ends in.
    `hits` are ordered by start."""
    tokens = json_text.tokens
    found: list[Range] = []
    covered = 0
    at = 0
    for _rule_id, start, end in hits:
        while at < len(tokens) and tokens[at][1] <= start:
            at += 1
        if at >= len(tokens) or tokens[at][0] > start or text[tokens[at][0]] != '"':
            continue
        last = tokens[_first_token_from(tokens, end) - 1]
        if last[0] < tokens[at][1]:
            continue
        left = max(tokens[at][1], covered)
        right = _member_end(text, json_text, last)
        if left >= right:
            continue
        covered = right
        found.append((left, right))
    return found


def widen_json_hits(
    text: str, hits: list[tuple[str, int, int]], json_text: JsonText
) -> tuple[list[tuple[str, int, int]], set[int]] | None:
    """Grow each hit to the JSON syntax unit it touches (SPEC 9.1): string content stays content, a scalar
    or container becomes the whole value, and a hit that holds no value text is dropped. Returns the hits
    and the starts of those that become quoted strings, or None if one hit spans two values."""
    escapes = [escape.span() for escape in _ESCAPE.finditer(text)] if "\\" in text else []
    quote_values = _CONTAINER_START.match(text) is not None
    tokens = json_text.tokens
    widened: list[tuple[str, int, int]] = []
    quoted: set[int] = set()
    at = 0
    for rule_id, start, end in hits:
        while at < len(tokens) and tokens[at][1] <= start:
            at += 1
        grown = _widen_hit(text, start, end, json_text, at, escapes)
        if grown is None:
            return None
        left, right, content = grown
        if left == right:
            continue
        if widened and left <= widened[-1][2]:
            widened[-1] = (widened[-1][0], widened[-1][1], max(widened[-1][2], right))
            continue
        widened.append((rule_id, left, right))
        if quote_values and not content:
            quoted.add(left)
    return widened, quoted
