"""Standard-tier detection (SPEC 4.10) and the hit merge and splice (SPEC section 7)."""

from typing import Any, NamedTuple

from . import _full_rules, _iban, _mnemonic, _rules
from ._json_text import JsonText
from ._patterns import Range
from ._placeholder import build_read_placeholder
from ._spec import ALGORITHMS, RULES, SpecError, strict_rules

Hit = tuple[str, int, int]

_PREPARE = {
    "regex": _rules.prepare_regex,
    "dotted-token": _rules.prepare_dotted_token,
    "pem-blocks": _rules.prepare_pem_blocks,
    "cookie-lines": _rules.prepare_cookie_lines,
    "auth-values": _rules.prepare_auth_values,
    "keyword-pairs": _rules.prepare_keyword_pairs,
    "quoted-pairs": _rules.prepare_quoted_pairs,
    "unquoted-pairs": _rules.prepare_unquoted_pairs,
    "key-pairs": _rules.prepare_key_pairs,
    "query-values": _rules.prepare_query_values,
}


def _prepare(rule: dict[str, Any], table: dict[str, Any]) -> tuple[str, _rules.Scanner]:
    prepare = table.get(rule["kind"])
    if prepare is None:
        raise SpecError("redaction spec holds an unknown rule kind")
    return rule["id"], prepare(rule)



class Detect(NamedTuple):
    """What decides the rule list of a scan: the failure mode (`strict`) and the opt-in `pii` group (SPEC 4)."""

    strict: bool
    pii: bool


def _prepare_all(rules: list[dict[str, Any]]) -> list[tuple[str, _rules.Scanner]]:
    return [_prepare(rule, _PREPARE) for rule in rules]


class _IbanRule(NamedTuple):
    rule_id: str
    scan: _iban.IbanScanner


_PII = [
    _IbanRule(rule["id"], _iban.prepare_iban(rule)) if rule["kind"] == "iban" else _prepare(rule, _PREPARE)
    for rule in RULES["pii"]
]
_MNEMONIC_RULES = [rule for rule in RULES["pipeline"] if rule["kind"] == "mnemonic"]
if len(_MNEMONIC_RULES) != 1:
    raise SpecError("redaction spec needs exactly one mnemonic rule")
_MNEMONIC_RULE = _MNEMONIC_RULES[0]
_MNEMONIC = _mnemonic.prepare_mnemonic(_MNEMONIC_RULE)
_STANDARD = [rule for rule in RULES["pipeline"] if rule["kind"] != "mnemonic"]
_COMPAT = _prepare_all(_STANDARD)
_STRICT_RULES = strict_rules(_STANDARD)
_STRICT = _prepare_all(_STRICT_RULES)
_STRICT_WEAK = frozenset(index for index, rule in enumerate(_STRICT_RULES) if rule.get("weak") is True)
_COMPAT_MIN_LENGTH: int = ALGORITHMS["text"]["minScanLength"]


def scan_floor(detect: Detect) -> int:
    """The shortest text (or object key) a scan looks at (SPEC 9.1): `strict` and `pii` scan every text."""
    return 0 if detect.strict or detect.pii else _COMPAT_MIN_LENGTH


_FULL_PREPARE = {
    "regex": _rules.prepare_regex,
    "token": _full_rules.prepare_token,
    "dash-chain": _full_rules.prepare_dash_chain,
    "sendgrid-key": _full_rules.prepare_sendgrid_key,
    "pem-key": _full_rules.prepare_pem_key,
    "credential-uri": _full_rules.prepare_credential_uri,
}


_FULL_PIPELINE = [_prepare(rule, _FULL_PREPARE) for rule in RULES["full"]]


def merge_hits(hits: list[Hit]) -> list[Hit]:
    """Sort by start (equal starts keep their order), then fold overlapping or touching ranges (SPEC 7)."""
    merged: list[Hit] = []
    for rule_id, start, end in sorted(hits, key=lambda hit: hit[1]):
        if merged and start <= merged[-1][2]:
            last_id, last_start, last_end = merged[-1]
            merged[-1] = (last_id, last_start, max(last_end, end))
        else:
            merged.append((rule_id, start, end))
    return merged


def _collect(
    entries: list[tuple[str, _rules.Scanner]],
    units: str,
    weak: frozenset[int] = frozenset(),
    boundary: list[Hit] | None = None,
) -> list[Hit]:
    """Every rule of the list over the text, in order, each range tagged with its rule id. The hits of
    rules that are not `weak` (SPEC 4.25) are also appended to `boundary` when it is given."""
    hits: list[Hit] = []
    for index, (rule_id, scan) in enumerate(entries):
        ranges: list[Range] = scan(units)
        found = [(rule_id, start, end) for start, end in ranges]
        hits.extend(found)
        if boundary is not None and index not in weak:
            boundary.extend(found)
    return hits


def _collect_pii(units: str) -> list[Hit]:
    hits: list[Hit] = []
    segments: list[Range] = [(0, len(units))]
    for rule in _PII:
        if isinstance(rule, _IbanRule):
            segments = []
            cursor = 0
            for start, end in rule.scan(units):
                hits.append((rule.rule_id, start, end))
                if cursor < start:
                    segments.append((cursor, start))
                cursor = max(cursor, end)
            if cursor < len(units):
                segments.append((cursor, len(units)))
            continue
        rule_id, scan = rule
        numeric = rule_id in ("phone", "card")
        for offset, limit in segments if numeric else [(0, len(units))]:
            for start, end in scan(units[offset:limit]):
                hits.append((rule_id, start + offset, end + offset))
    return hits


def detect(
    units: str, options: Detect, full: tuple[Hit, ...] | list[Hit], json_text: JsonText | None
) -> list[Hit]:
    """The merged hits of the standard rules of `options` over the whole unit string."""
    return merge_hits(detect_raw(units, options, full, json_text))


def detect_raw(
    units: str, options: Detect, full: tuple[Hit, ...] | list[Hit], json_text: JsonText | None
) -> list[Hit]:
    """The hits of `detect` before the merge: one per rule match, in rule order. A whole JSON text widens
    each of them on its own (SPEC 9.1), so a merged range cannot hide a hit it absorbed."""
    if len(units) < scan_floor(options):
        return []
    boundary: list[Hit] = []
    hits = _collect(
        _STRICT if options.strict else _COMPAT,
        units,
        _STRICT_WEAK if options.strict else frozenset(),
        boundary,
    )
    pii = _collect_pii(units) if options.pii else []
    selected = tuple((start, end) for _, start, end in merge_hits([*full, *boundary, *pii]))
    mnemonic = [
        (_MNEMONIC_RULE["id"], start, end)
        for start, end in _MNEMONIC(units, selected, json_text)
    ]
    return [*full, *hits, *mnemonic, *pii]


def detect_full_rules(units: str) -> list[Hit]:
    """The hits of the full-tier rules over one unit string (no windows), by start, then end (SPEC 4.17)."""
    return sorted(_collect(_FULL_PIPELINE, units), key=lambda hit: (hit[1], hit[2]))


def splice(units: str, hits: list[Hit], quoted: set[int] | None = None) -> str:
    """The text with every (merged) hit replaced by its read placeholder."""
    parts: list[str] = []
    cursor = 0
    for rule_id, start, end in hits:
        parts.append(units[cursor:start])
        placeholder = build_read_placeholder(rule_id)
        parts.append(f'"{placeholder}"' if quoted is not None and start in quoted else placeholder)
        cursor = end
    parts.append(units[cursor:])
    return "".join(parts)
