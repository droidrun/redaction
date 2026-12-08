"""The rule kinds of the standard tier (SPEC section 4), one interpreter per kind.

Each `prepare_*` takes a rule of the spec pipeline, compiles what it needs once and returns a
scanner: a function from a unit string to the ranges the rule finds, in the order of its kind.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ._evidence import has_value_evidence, is_doc_placeholder, is_trivial_value, trim
from ._ipv6 import is_ipv6
from ._keys import (
    exact_key_form,
    is_localized_password,
    is_mnemonic_key,
    is_secret_key_name,
    key_verdict,
)
from ._patterns import (
    CharTest,
    Range,
    char_test,
    compile_pattern,
    contains_test,
    fold_lower,
    run_end,
    run_pattern,
    search_from,
)
from ._placeholder import is_placeholder_value, placeholder_end_at
from ._runs import (
    closing_quote,
    guarded_run_end,
    label_start,
    percent_decode,
    remembered_ampersand,
    remembered_run_end,
    run_classes,
    trim_query_value,
    word_before,
)
from ._spec import KEYS, RULES, SpecError

Scanner = Callable[[str], list[Range]]
Filter = Callable[..., bool]
_STATUS_WORDS = frozenset(RULES["statusWords"])
_TWO_ASCII_DIGITS = re.compile(r"[0-9][A-Z0-9]*[0-9]")
_TWO_ASCII_CAPITALS = re.compile(r"[A-Z][A-Z0-9]*[A-Z]")
_LETTERS_THEN_DIGITS = re.compile(r"[A-Za-z]{2,}[0-9]+")
_ASCII_WORD = re.compile(r"[A-Za-z0-9_]")
_COMPACT_DATE = re.compile(r"(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])")
_DATE_YEAR = re.compile(r"(?:19|20)[0-9]{2}")
_DATE_TAIL = re.compile(r"(?:-(?:0[1-9]|1[0-2])-|/(?:0[1-9]|1[0-2])/|\.(?:0[1-9]|1[0-2])\.)(?:0[1-9]|[12][0-9]|3[01])")
_PASSWORD_TAILS = frozenset(re.split(r"[ '’]", key)[-1] for key in KEYS["localizedPasswords"])


def _group_span(match: re.Match[str], group: int) -> Range | None:
    """The span of a capture group, or None when the group did not take part in the match."""
    span = match.span(group)
    return None if span[0] == -1 else span


def _passes_luhn(value: str) -> bool:
    total = 0
    doubled = False
    for unit in reversed(value):
        if not "0" <= unit <= "9":
            continue
        digit = ord(unit) - 48
        term = 2 * digit if doubled else digit
        total += term - 9 if term > 9 else term
        doubled = not doubled
    return total % 10 == 0


def _passes_mac(value: str) -> bool:
    digits = value.replace(":", "").replace("-", "").replace(".", "")
    return len(digits) == 12 and digits.strip("0") != "" and digits.strip("fF") != ""


def _prepare_check(rule: dict[str, Any]) -> Callable[[str], bool]:
    """The named check a `regex` rule asks for (SPEC 5.8–5.9); unknown names stop package load."""
    check = rule.get("check")
    if check is None:
        return lambda value: True
    min_colons = rule.get("minColons", 0)
    if check == "ipv6":
        return lambda value: is_ipv6(value, min_colons)
    if check == "ipv6-zone":
        return lambda value: is_ipv6(value.split("%", 1)[0], min_colons)
    if check == "otp-alphanumeric":
        return lambda value: (
            _TWO_ASCII_DIGITS.search(value) is not None
            and _TWO_ASCII_CAPITALS.search(value) is not None
            and _LETTERS_THEN_DIGITS.fullmatch(value) is None
        )
    if check == "luhn":
        return _passes_luhn
    if check == "mac":
        return _passes_mac
    raise SpecError("redaction spec holds an unknown check")


def _prepare_ignored_suffix(rule: dict[str, Any]) -> Callable[[str], bool]:
    """True when the lower-cased candidate ends with one of the listed literals (SPEC 4.1)."""
    suffixes = tuple(rule.get("ignoreSuffixes", ()))
    return lambda value: len(suffixes) > 0 and fold_lower(value).endswith(suffixes)


def _prepare_ignored_context(rule: dict[str, Any]) -> Callable[[str, int], bool]:
    """True when the word before the match is one of the listed words (SPEC 4.1 `ignoreAfterWords`)."""
    words = frozenset(rule.get("ignoreAfterWords", ()))
    labels = rule.get("ignoreAfterLabels", ())
    is_gap = char_test(rule["afterGapClass"]) if "afterGapClass" in rule else lambda unit: False

    def ignored(text: str, at: int) -> bool:
        if words and word_before(text, at, is_gap) in words:
            return True
        if not labels:
            return False
        end = at
        while end and at - end < 64 and text[end - 1] in " \t:=#":
            end -= 1
        for label in labels:
            start = end - len(label)
            if start >= 0 and (not start or not _ASCII_WORD.fullmatch(text[start - 1])):
                if fold_lower(text[start:end]) == label:
                    return True
        return False

    return ignored


def _prepare_edges(rule: dict[str, Any]) -> Callable[[str, int, int], bool]:
    """True when the unit before the whole match is in `ignoreBeforeClass` or the unit after it is in
    `ignoreAfterClass` (SPEC 4.1): the match is a piece of something longer."""
    blocks_before = char_test(rule["ignoreBeforeClass"]) if "ignoreBeforeClass" in rule else None
    blocks_after = char_test(rule["ignoreAfterClass"]) if "ignoreAfterClass" in rule else None

    def is_piece(text: str, match_start: int, match_end: int) -> bool:
        if blocks_before is not None and match_start > 0 and blocks_before(text[match_start - 1]):
            return True
        return blocks_after is not None and match_end < len(text) and blocks_after(text[match_end])

    return is_piece


def _numeric_fragment(text: str, start: int, end: int, mode: str) -> bool:
    before = text[start - 1] if start else ""
    after = text[end : end + 1]
    digit_before = start >= 2 and "0" <= text[start - 2] <= "9"
    digit_after = end + 1 < len(text) and "0" <= text[end + 1] <= "9"
    if mode == "run":
        return before in ("+", ".", "-") or (before == " " and digit_before) or (
            after in (" ", ".", "-") and digit_after
        )
    punctuation = ("-", ".", "/", ":")
    return (before in punctuation and digit_before) or (after in punctuation and digit_after)


def _is_date(value: str, text: str, end: int) -> bool:
    core = value[2:] if value.startswith(("G-", "g-")) else value
    return _COMPACT_DATE.fullmatch(core) is not None or (
        _DATE_YEAR.fullmatch(core) is not None and _DATE_TAIL.match(text, end, end + 6) is not None
    )


def _prepare_trim(rule: dict[str, Any]) -> Callable[[str, Range], Range | None]:
    """The longest part of a failed candidate, cut at group separators, that has a lead, enough digits and
    passes the check (SPEC 4.1 `trimGroups`): the digits in descending order, then the leftmost."""
    spec = rule["trimGroups"]
    is_separator = char_test(spec["separatorClass"])
    is_lead = char_test(spec["leadClass"])
    passes_check = _prepare_check(rule)

    def trim(text: str, span: Range) -> Range | None:
        start, end = span
        starts = [start]
        ends: list[int] = []
        digits_before = [0]
        for at in range(start, end):
            separator = is_separator(text[at])
            digits_before.append(digits_before[-1] + (0 if separator else 1))
            if separator:
                ends.append(at)
                starts.append(at + 1)
        ends.append(end)
        best: Range | None = None
        best_digits = 0
        for first in starts:
            for last in ends:
                if last <= first or (first == start and last == end):
                    continue
                digits = digits_before[last - start] - digits_before[first - start]
                if digits < spec["minDigits"] or digits > spec["maxDigits"] or digits <= best_digits:
                    continue
                if is_lead(text[first]) and passes_check(text[first:last]):
                    best = (first, last)
                    best_digits = digits
        return best

    return trim


def _prepare_filter(rule: dict[str, Any]) -> Filter:
    """The filters of SPEC 4.1 step 3: `passes(text, candidate, whole match)`."""
    has_class = contains_test(rule["requireClass"]) if "requireClass" in rule else None
    literal = rule.get("requireLiteral")
    ignored = frozenset(rule.get("ignoreEquals", ()))
    ignore_status_words = rule.get("ignoreStatusWords") is True
    drops_placeholder = rule.get("dropPlaceholder") is True
    has_ignored_suffix = _prepare_ignored_suffix(rule)
    has_ignored_context = _prepare_ignored_context(rule)
    is_piece = _prepare_edges(rule)
    passes_check = _prepare_check(rule)
    numeric_edges = rule.get("numericEdges")
    ignore_date = rule.get("ignoreDate") is True

    def passes(text: str, span: Range, whole: Range, with_check: bool = True) -> bool:
        start, end = span
        value = text[start:end]
        if has_class is not None and not has_class(value):
            return False
        if literal is not None and literal not in value:
            return False
        if value in ignored or has_ignored_suffix(value):
            return False
        if ignore_status_words and fold_lower(value) in _STATUS_WORDS:
            return False
        if has_ignored_context(text, whole[0]) or is_piece(text, whole[0], whole[1]):
            return False
        if numeric_edges is not None and _numeric_fragment(text, start, end, numeric_edges):
            return False
        if ignore_date and _is_date(value, text, end):
            return False
        if with_check and not passes_check(value):
            return False
        return not (drops_placeholder and is_placeholder_value(text, start, end))

    return passes


Candidate = tuple[Range, Range]
"""A range a pattern found and the whole match it came from (a group can be smaller than the match)."""


def _prepare_guarded(rule: dict[str, Any]) -> Callable[[str], list[Candidate]]:
    pattern = compile_pattern(rule["pattern"])
    blocks_before = char_test(rule["notBefore"]) if "notBefore" in rule else None
    blocks_after = char_test(rule["notAfter"]) if "notAfter" in rule else None

    def scan(text: str) -> list[Candidate]:
        found: list[Candidate] = []
        position = 0
        while (match := search_from(pattern, text, position)) is not None:
            start, end = match.span()
            before = text[start - 1] if start > 0 else None
            after = text[end] if end < len(text) else None
            blocked_before = blocks_before is not None and before is not None and blocks_before(before)
            blocked_after = blocks_after is not None and after is not None and blocks_after(after)
            if blocked_before or blocked_after:
                position = start + 1
                continue
            found.append(((start, end), (start, end)))
            position = match.end()
        return found

    return scan


def _prepare_group(rule: dict[str, Any]) -> Callable[[str], list[Candidate]]:
    pattern = compile_pattern(rule["pattern"])
    group = rule.get("group", 0)

    def scan(text: str) -> list[Candidate]:
        found: list[Candidate] = []
        for match in pattern.finditer(text):
            span = _group_span(match, group)
            if span is not None:
                found.append((span, match.span()))
        return found

    return scan


def prepare_regex(rule: dict[str, Any]) -> Scanner:
    is_guarded = "notBefore" in rule or "notAfter" in rule
    scan = _prepare_guarded(rule) if is_guarded else _prepare_group(rule)
    passes = _prepare_filter(rule)
    if "trimGroups" not in rule:
        return lambda text: [span for span, whole in scan(text) if passes(text, span, whole)]
    trim = _prepare_trim(rule)

    def scan_trimmed(text: str) -> list[Range]:
        ranges: list[Range] = []
        for span, whole in scan(text):
            if passes(text, span, whole):
                ranges.append(span)
            elif passes(text, span, whole, False):
                part = trim(text, span)
                if part is not None:
                    ranges.append(part)
        return ranges

    return scan_trimmed


def prepare_cookie_lines(rule: dict[str, Any]) -> Scanner:
    pattern = compile_pattern(rule["prefix"])
    classes = run_classes(rule)
    passes = _prepare_filter(rule)

    def scan(text: str) -> list[Range]:
        ranges: list[Range] = []
        position = 0
        while (match := search_from(pattern, text, position)) is not None:
            start = match.end()
            end = guarded_run_end(text, start, classes)
            if end == start:
                position = match.start() + 1
                continue
            position = end
            if passes(text, (start, end), (match.start(), end)):
                ranges.append((start, end))
        return ranges

    return scan


def prepare_dotted_token(rule: dict[str, Any]) -> Scanner:
    lead = rule["lead"]
    separator = rule["separator"]
    minimum = rule["minSegment"]
    segments = rule["segments"]
    segment_run = run_pattern(rule["segmentClass"])
    is_word = char_test(rule["wordClass"])

    def word_at(text: str, at: int) -> bool:
        return 0 <= at < len(text) and is_word(text[at])

    def is_boundary(text: str, at: int) -> bool:
        return word_at(text, at - 1) != word_at(text, at)

    def match_at(text: str, start: int) -> tuple[int | None, int]:
        """(end of the token or None, end of the first segment's run)."""
        position = start + len(lead)
        first_run_end = position
        for segment in range(segments):
            end = run_end(segment_run, text, position)
            if segment == 0:
                first_run_end = end
            length = end - position
            if length < minimum:
                return None, first_run_end
            if segment < segments - 1:
                if text[end : end + 1] != separator:
                    return None, first_run_end
                position = end + 1
                continue
            for take in range(length, minimum - 1, -1):
                if is_boundary(text, position + take):
                    return position + take, first_run_end
        return None, first_run_end

    def scan(text: str) -> list[Range]:
        ranges: list[Range] = []
        search_at = 0
        skip_until = 0
        while (start := text.find(lead, search_at)) != -1:
            search_at = start + 1
            if start < skip_until or not is_boundary(text, start):
                continue
            end, first_run_end = match_at(text, start)
            if end is None:
                skip_until = first_run_end
                continue
            ranges.append((start, end))
            search_at = end
        return ranges

    return scan


def prepare_pem_blocks(rule: dict[str, Any]) -> Scanner:
    header = compile_pattern(rule["header"])
    footer = compile_pattern(rule["footer"])
    marker = rule["footerMarker"]
    body = run_pattern(rule["bodyChar"])
    body_limit = rule["bodyLimit"]

    def scan(text: str) -> list[Range]:
        ranges: list[Range] = []
        covered = 0
        for match in header.finditer(text):
            start = match.start()
            if start < covered:
                continue
            body_start = match.end()
            body_end = run_end(body, text, body_start, body_limit)
            # Only a marker that starts before the end of the body counts, so the search stops where the
            # last such marker would end: a header never scans the rest of the text.
            footer_at = text.find(marker, body_start, body_end + len(marker) - 1)
            found = footer.match(text, footer_at) if footer_at != -1 else None
            covered = found.end() if found is not None else body_end
            ranges.append((start, covered))
        return ranges

    return scan


def _word_ends(text: str, at: int, is_word: Callable[[str], bool]) -> bool:
    return at >= len(text) or not is_word(text[at])


def _prepare_scheme(rule: dict[str, Any]) -> Scanner:
    pattern = compile_pattern(rule["scheme"])
    value_run = run_pattern(rule["valueClass"])
    lower_run = run_pattern(rule["lowerClass"])
    is_upper = char_test(rule["upperClass"])
    is_word = char_test(rule["wordClass"])
    minimum = rule["minValueLength"]

    def scan(text: str) -> list[Range]:
        ranges: list[Range] = []
        position = 0
        while (match := search_from(pattern, text, position)) is not None:
            start = match.end()
            end = run_end(value_run, text, start)
            lower_end = run_end(lower_run, text, start)
            first = text[start : start + 1]
            capitalized_end = (
                run_end(lower_run, text, start + 1) if first != "" and is_upper(first) else start
            )
            is_plain_word = lower_end > start and _word_ends(text, lower_end, is_word)
            is_capitalized = capitalized_end > start + 1 and _word_ends(text, capitalized_end, is_word)
            if end - start < minimum or is_plain_word or is_capitalized:
                position = match.start() + 1
                continue
            ranges.append((start, end))
            position = end
        return ranges

    return scan


def prepare_auth_values(rule: dict[str, Any]) -> Scanner:
    bearers = [compile_pattern(rule[name]) for name in ("bearer", "bearerAlso", "bearerWide") if name in rule]
    scheme = _prepare_scheme(rule)
    plain_words = frozenset(rule["plainWords"])
    headers = [compile_pattern(pattern) for pattern in rule.get("header", ())]

    def bearer_spans(text: str) -> list[Range]:
        """Group 1 of every match: each Bearer pattern is a search of its own (SPEC 4.5)."""
        spans = (_group_span(match, 1) for pattern in bearers for match in pattern.finditer(text))
        return [span for span in spans if span is not None]

    def scan(text: str) -> list[Range]:
        candidates = bearer_spans(text) + scheme(text)
        ranges = [
            (start, end)
            for start, end in candidates
            if fold_lower(text[start:end]) not in plain_words and not is_placeholder_value(text, start, end)
        ]
        for header in headers:
            for match in header.finditer(text):
                arg, end = match.span(3)
                if fold_lower(match[2]) != "bearer" and not is_placeholder_value(text, arg, end):
                    ranges.append(match.span(1))
        return ranges

    return scan


def _real_pair_values(text: str, ranges: list[Range]) -> list[Range]:
    """Pair values: not empty, not a placeholder, not a doc mask or stand-in (SPEC 4.7 step 4)."""
    kept: list[Range] = []
    for start, end in ranges:
        if end <= start or is_placeholder_value(text, start, end):
            continue
        value = text[start:end]
        if not is_trivial_value(value) and not is_doc_placeholder(value):
            kept.append((start, end))
    return kept


def prepare_keyword_pairs(rule: dict[str, Any]) -> Scanner:
    pattern = compile_pattern(rule["prefix"])
    classes = run_classes(rule)
    is_ident = char_test(rule["identChar"])
    minimum = rule["minValueLength"]
    window = rule["window"]
    lookback = rule["labelLookback"]

    def scan(text: str) -> list[Range]:
        ranges: list[Range] = []
        position = 0
        while (match := search_from(pattern, text, position)) is not None:
            value_start = match.end()
            value_end = guarded_run_end(text, value_start, classes, window)
            if value_end - value_start < minimum:
                position = match.start() + 1
                continue
            label = label_start(text, match.start(), is_ident, lookback)
            start, end = trim_query_value(text, label, (value_start, value_end))
            marker_end = placeholder_end_at(text, start)
            accepted = (
                end > start and marker_end < end
                and not (marker_end == end - 1 and text[marker_end:end] == "}")
                and has_value_evidence(text[start:end])
            )
            if not accepted:
                position = value_start
                continue
            # A value that filled the window runs on to the end of its run (no suffix of a long secret
            # is left behind); only now, so a rejected candidate never rescans it.
            full = guarded_run_end(text, end, classes) if end - start == window else end
            ranges.append((start, full))
            position = max(full, value_start)
        return ranges

    return scan


def prepare_quoted_pairs(rule: dict[str, Any]) -> Scanner:
    pattern = compile_pattern(rule["label"])
    value_limit = rule["valueLimit"]

    def scan(text: str) -> list[Range]:
        ranges: list[Range] = []
        position = 0
        while (match := search_from(pattern, text, position)) is not None:
            start = match.end()
            layers = len(match.group(1))
            limit = min(len(text), start + value_limit)
            closing = closing_quote(text, start, match.group(2), layers, limit)
            if closing is None:
                ranges.append((start, len(text)))
                break
            value_end = closing[0] - closing[1]
            ranges.append((start, value_end))
            position = value_end
        return _real_pair_values(text, ranges)

    return scan


def prepare_unquoted_pairs(rule: dict[str, Any]) -> Scanner:
    pattern = compile_pattern(rule["prefix"])
    classes = run_classes(rule)

    def scan(text: str) -> list[Range]:
        ranges: list[Range] = []
        position = 0
        while (match := search_from(pattern, text, position)) is not None:
            start = match.end()
            end = guarded_run_end(text, start, classes)
            if end == start:
                position = match.start() + 1
                continue
            position = end
            ranges.append(trim_query_value(text, match.start(), (start, end)))
        return _real_pair_values(text, ranges)

    return scan


def _prepare_kept_value(rule: dict[str, Any]) -> Callable[[str, str, str], bool]:
    """`kept(key, value, verdict)`: True for a value that stays under a key whose verdict says secret (SPEC 4.18
    step 3): a stand-in, a documentation placeholder, a status word, an authorization scheme word under an
    authorization key, and (under a `string` verdict) a plain number."""
    is_digit = char_test(rule["digitClass"])
    min_stand_in = rule["standInMinLength"]
    scheme_words = frozenset(rule["schemeWords"])
    scheme_keys = frozenset(rule["schemeKeys"])

    def is_kept(key: str, value: str, verdict: str) -> bool:
        is_stand_in = len(value) >= min_stand_in and is_trivial_value(value)
        if is_stand_in or is_doc_placeholder(value):
            return True
        word = fold_lower(trim(value))
        if word in _STATUS_WORDS:
            return True
        if word in scheme_words and fold_lower(key).replace("-", "").replace("_", "") in scheme_keys:
            return True
        return verdict == "string" and all(is_digit(unit) for unit in value)

    return is_kept


def _is_backslash(unit: str) -> bool:
    return unit == "\\"


def _localized_password_start(
    text: str, start: int, end: int, quote: str, is_key: CharTest, key_max: int
) -> int | None:
    """Find the longest exact local alias within a bounded lookback, without changing offsets."""
    if exact_key_form(text[start:end]) not in _PASSWORD_TAILS:
        return None
    floor = max(0, end - key_max)
    if quote:
        for at in range(end - 1, max(-1, floor - 2), -1):
            unit = text[at]
            if unit == quote:
                return at + 1 if is_localized_password(text[at + 1 : end]) else None
            if unit in "\r\n\u2028\u2029":
                break
        return None
    alias_start = None
    for at in range(start, floor - 1, -1):
        if at and (is_key(text[at - 1]) or text[at - 1] in "'’"):
            continue
        if is_localized_password(text[at:end]):
            alias_start = at
    return alias_start


def _prepare_key_before(rule: dict[str, Any]) -> Callable[[str, int], tuple[int, int, bool] | None]:
    """The key that stands before the separator at `at`: spaces, an optional (escaped) quote, then up to
    `keyMax` units of `keyChar` (SPEC 4.18 step 1); None when no key stands there. The third item tells
    whether the key stood in quotes."""
    is_gap = char_test(rule["gapClass"])
    is_quote = char_test(rule["quoteChar"])
    is_key = char_test(rule["keyChar"])
    key_max = rule["keyMax"]

    def key_before(text: str, at: int) -> tuple[int, int, bool] | None:
        unbounded = len(text)
        end = label_start(text, at, is_gap, unbounded)
        # A quoted subscript (`config['password'] = ...`): the `]` is not part of the key.
        if end > 1 and text[end - 1] == "]" and is_quote(text[end - 2]):
            end -= 1
        quote = text[end - 1] if end > 0 and is_quote(text[end - 1]) else ""
        escaped = False
        if quote:
            quote_at = end - 1
            end = label_start(text, end - 1, _is_backslash, unbounded)
            escaped = end != quote_at
        start = label_start(text, end, is_key, key_max)
        if start == end:
            return None
        localized = None if escaped else _localized_password_start(text, start, end, quote, is_key, key_max)
        if localized is None:
            key = text[start:end]
            if is_mnemonic_key(key) or is_localized_password(key):
                return None
            return start, end, bool(quote)
        return localized, end, bool(quote)

    return key_before


def _skip_units(text: str, at: int, test: CharTest) -> int:
    """The end of the run of units that satisfy `test`, starting at `at`."""
    while at < len(text) and test(text[at]):
        at += 1
    return at


@dataclass(frozen=True)
class _Value:
    start: int
    stop: int
    restart: int
    closed: bool = True
    bracketed: bool = False
    # The end of the old shape of a widened value (-1 for none): when the widened value is kept, the old range
    # is still output.
    fallback: int = -1


def _bracket_end(text: str, at: int, limit: int, is_open: CharTest, is_close: CharTest) -> int:
    """The end (after the matching bracket) of the bracketed value that opens at `at`, or -1: `{ [` count up,
    `} ]` count down, double-quoted strings (with backslash escapes) are skipped;
    -1 when the bracket or a string is not closed before `limit`."""
    depth = 0
    in_string = False
    i = at
    while i < limit:
        unit = text[i]
        if in_string:
            if unit == "\\":
                i += 1
            elif unit == '"':
                in_string = False
        elif unit == '"':
            in_string = True
        elif is_open(unit):
            depth += 1
        elif is_close(unit):
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _prepare_block_end(rule: dict[str, Any]) -> Callable[[str, int, int], int]:
    """The end of the YAML block scalar whose header (`|` or `>`, up to two indicator units, spaces) starts at
    `at` and ends the line, for a key that starts at `key_start`: the end of the last line below the key
    line's indentation that is not blank, or -1 when there is no header or no such line."""
    is_mark = char_test(rule["markChar"])
    is_break = char_test(rule["breakChar"])
    is_indent = char_test(rule["indentChar"])

    def block_end(text: str, at: int, key_start: int) -> int:
        head = at + 1
        while head - at <= 2 and head < len(text) and is_mark(text[head]):
            head += 1
        head = _skip_units(text, head, is_indent)
        if head >= len(text) or not is_break(text[head]):
            return -1
        line_start = key_start
        while line_start > 0 and not is_break(text[line_start - 1]):
            line_start -= 1
        key_indent = _skip_units(text, line_start, is_indent) - line_start
        end = -1
        line = head + 1
        while line <= len(text):
            indent_end = _skip_units(text, line, is_indent)
            line_end = indent_end
            while line_end < len(text) and not is_break(text[line_end]):
                line_end += 1
            if line_end > indent_end:
                if indent_end - line <= key_indent:
                    break
                end = line_end
            line = line_end + 1
        return end

    return block_end


def prepare_key_pairs(rule: dict[str, Any]) -> Scanner:
    """`key: value` pairs decided by the key verdict of SPEC 6 (SPEC 4.18), added to the quoted and unquoted
    pair rules in `strict`."""
    pattern = compile_pattern(rule["label"])
    classes = run_classes(rule)
    is_kept = _prepare_kept_value(rule)
    key_before = _prepare_key_before(rule)
    block_end = _prepare_block_end(rule)
    is_ident = char_test(rule["identChar"])
    is_gap = char_test(rule["gapClass"])
    is_quote = char_test(rule["quoteChar"])
    is_open = char_test(rule["openChar"])
    is_close = char_test(rule["closeChar"])
    is_block_start = char_test(rule["blockChar"])
    is_break = char_test(rule["breakChar"])
    value_limit = rule["valueLimit"]
    lookback = rule["labelLookback"]
    kept_max = rule["keptMaxLength"]

    def query_end(text: str, next_amp: Callable[[int], int], label: int, value: Range) -> int:
        before = text[label - 1] if label > 0 else ""
        if before not in ("?", "&"):
            return value[1]
        amp = next_amp(value[0])
        return value[1] if amp == -1 or amp >= value[1] else amp

    def scan(text: str) -> list[Range]:
        ranges: list[Range] = []
        run_end_of = remembered_run_end(text, classes)
        next_amp = remembered_ampersand(text)
        # The end of the last bracketed value or block: one that opens inside it is read as a plain run.
        covered = [0]

        def open_value(start: int) -> _Value:
            return _Value(start, len(text), len(text), closed=False)

        def read_quoted(start: int, quote: str, layers: int, origin: int) -> _Value:
            # A triple quote, a value read from the next line and a doubled quote that the old rule closed
            # earlier let the search go on inside the value, so a pair inside it is still found.
            limit = min(len(text), start + value_limit)
            if layers == 0 and text[start : start + 2] == quote * 2:
                close = text.find(quote * 3, start + 2, min(len(text), limit + 2))
                if close == -1 or close >= limit:
                    return open_value(start + 2)
                return _Value(start + 2, close, origin)
            closing = closing_quote(text, start, quote, layers, limit, True)
            if closing is None:
                return open_value(start)
            stop = closing[0] - closing[1]
            early = closing_quote(text, start, quote, layers, limit)
            early_stop = start if early is None else early[0] - early[1]
            restart = max(early_stop, start) if start == origin else origin
            fallback = early_stop if start == origin and early_stop != stop else -1
            return _Value(start, stop, restart, fallback=fallback)

        def read_bracketed(start: int, key_start: int) -> _Value:
            end = _bracket_end(text, start, min(len(text), start + value_limit), is_open, is_close)
            # A bracket that is not closed reaches to the end of its line; the plain run of the same start
            # (the old value) stays inside the range either way.
            if end == -1:
                end = start
                while end < len(text) and not is_break(text[end]):
                    end += 1
            label = label_start(text, key_start, is_ident, lookback)
            stop = max(end, query_end(text, next_amp, label, (start, run_end_of(start))))
            covered[0] = stop
            return _Value(start, stop, start, bracketed=True)

        def read_value(match: re.Match[str], key_start: int, key_quote: bool, start: int) -> _Value | None:
            separator = match.start()
            quote = match.group(2)
            layers = len(match.group(1) or "")
            is_colon = text[separator] == ":" and text[separator + 1 : separator + 2] != "="
            is_next_line = key_quote and is_colon and start < len(text) and is_break(text[start])
            if quote is None and is_next_line:
                # A quoted key, a colon and a line break: the value may start on the next line.
                after = _skip_units(text, start, is_gap)
                unit = text[after] if after < len(text) else ""
                if unit and is_quote(unit):
                    quote, layers, start = unit, 0, after + 1
                elif unit and is_open(unit):
                    start = after
            if quote is not None:
                return read_quoted(start, quote, layers, match.end())
            unit = text[start] if start < len(text) else ""
            if unit and is_open(unit) and start >= covered[0]:
                return read_bracketed(start, key_start)
            if unit and start >= covered[0] and is_colon and is_block_start(unit):
                end = block_end(text, start, key_start)
                if end != -1:
                    covered[0] = end
                    return _Value(start, end, start)
            run_stop = run_end_of(start)
            if run_stop == start:
                return None
            label = label_start(text, key_start, is_ident, lookback)
            return _Value(start, query_end(text, next_amp, label, (start, run_stop)), start)

        position = 0
        while (match := search_from(pattern, text, position)) is not None:
            start = match.end()
            position = start
            key = key_before(text, match.start())
            if key is None:
                continue
            key_start, key_end, key_quote = key
            key_text = text[key_start:key_end]
            verdict = key_verdict(key_text)
            if verdict == "none":
                continue
            value = read_value(match, key_start, key_quote, start)
            if value is None:
                position = match.start() + 1
                continue
            if not value.closed:
                if value.start < len(text) and not is_placeholder_value(text, value.start, len(text)):
                    ranges.append((value.start, len(text)))
                break
            begin = value.start

            def redacts(stop: int) -> bool:
                if stop <= begin or is_placeholder_value(text, begin, stop):
                    return False
                is_stand_in = stop - begin <= kept_max and not value.bracketed
                return not (is_stand_in and is_kept(key_text, text[begin:stop], verdict))

            # A widened value never vetoes what the old shape of the value hid.
            stop = value.stop
            if not redacts(stop) and value.fallback >= 0:
                stop = value.fallback
            if not redacts(stop):
                continue
            ranges.append((begin, stop))
            position = max(value.restart, position)
        return ranges

    return scan


def prepare_query_values(rule: dict[str, Any]) -> Scanner:
    query_key = compile_pattern(rule["queryKey"])
    not_value_end = run_pattern(rule["valueEnd"], negate=True)
    not_nested_end = run_pattern(rule["nestedEnd"], negate=True)
    query_only = frozenset(rule["queryOnlyKeys"])
    nested_limit = rule["nestedLimit"]
    drops_placeholder = rule.get("dropPlaceholder") is True

    def is_secret_param(key: str) -> bool:
        return is_secret_key_name(key) or fold_lower(key) in query_only

    def has_secret_param(units: str) -> bool:
        return any(is_secret_param(percent_decode(match.group(1))) for match in query_key.finditer(units))

    def scan(text: str) -> list[Range]:
        ranges: list[Range] = []
        budget = rule["decodeBudget"]
        position = 0
        while (match := search_from(query_key, text, position)) is not None:
            value_start = match.end()
            position = value_start
            if is_secret_param(percent_decode(match.group(1))):
                end = run_end(not_value_end, text, value_start)
                if end > value_start:
                    ranges.append((value_start, end))
                position = max(value_start, end)
                continue
            if budget <= 0:
                continue
            end = run_end(not_nested_end, text, value_start, nested_limit)
            budget -= end - value_start
            raw = text[value_start:end]
            if "%" not in raw:
                continue
            decoded = percent_decode(raw)
            if decoded != raw and has_secret_param("?" + decoded):
                ranges.append((value_start, end))
        if not drops_placeholder:
            return ranges
        return [
            (start, end)
            for start, end in ranges
            if end > start and not is_placeholder_value(text, start, end)
        ]

    return scan
