"""Mnemonic item boundaries beyond the shared conformance vectors."""

import json
import time
from itertools import product

import pytest
from droidrun_redaction import redact_text

WORDS = ("pipe", "ability", "frown")
SEPARATORS = (" ", "\t", ", ", ",, ; ", "; ")
WRAPPERS = ("{}", "'{}'", '"{}"', "[{}]", '["{}"]')
FIELDS = (' hour: ok', ',, "hour maid": "keep"', '; "hour-of-day" := ok')
MASK = "[REDACTED:mnemonic]"


@pytest.fixture(params=("compat", "strict"))
def redact(request):
    return lambda text: redact_text(text, mode=request.param).value


@pytest.mark.parametrize("mode", ("compat", "strict"))
@pytest.mark.parametrize("tier", ("standard", "full"))
def test_deep_json_quotes_scalar_hit(mode, tier):
    depth = 1100
    source = "[" * depth + '{"password":123456789}' + "]" * depth
    result = redact_text(source, mode=mode, tier=tier)
    assert result.value == source.replace("123456789", '"[REDACTED:generic-keyword]"')
    assert dict(result.hits) == {"generic-keyword": 1}


def test_deep_invalid_json_uses_plain_text_splicing():
    source = "[" * 1100 + '{"password":123456789}' + "]" * 1099
    result = redact_text(source)
    assert result.value == source.replace("123456789", "[REDACTED:generic-keyword]")


def test_labelled_lists_preserve_following_keys(redact):
    for separator, wrappers in product(SEPARATORS, product(WRAPPERS, repeat=3)):
        words = separator.join(wrap.format(word) for wrap, word in zip(wrappers, WORDS, strict=True))
        for field in FIELDS:
            source = f"seed: {words}{field}"
            result = redact(source)
            assert result.endswith(field), source
            assert all(word not in result for word in WORDS), source


def test_ordinary_values_preserve_following_bytes(redact):
    for field in FIELDS:
        for value in ("zzz", "nonword", "https://example.test", "O'Brien family backup"):
            assert redact(f"mnemonic: {value}{field}") == f"mnemonic: {MASK}{field}"


def test_apostrophes_in_label_prefix_do_not_affect_mnemonic_masking(redact):
    lists = (
        ("'pipe' 'hour' 'maid'", f"'{MASK}' '{MASK}' '{MASK}'"),
        ("'pipe, hour, maid, ability, able, about, above, absent, absorb, abstract, absurd, frown'", f"'{MASK}'"),
    )
    for prefix, (words, masked_words) in product(("René's", "users'", "user2'", "name_'", "don't log"), lists):
        note = f"{prefix} seed: {words}"
        masked = f"{prefix} seed: {masked_words}"
        assert redact(note) == masked
        result = redact(json.dumps({"note": note, "hour": 42}))
        assert result == json.dumps({"note": masked, "hour": 42})
        assert json.loads(result)["hour"] == 42


def test_label_after_unicode_line_separator_preserves_sibling_keys(redact):
    for value in ("zzz", "pipe, hour, maid"):
        note, masked = f"before\u2028mnemonic: {value}", f"before\u2028mnemonic: {MASK}"
        for key in ("hour", "hour maid", "address[city]", "hour.of-day", 'a"b'):
            source, expected = (json.dumps({"note": item, key: 42}, ensure_ascii=False) for item in (note, masked))
            result = redact(source)
            assert result == expected
            assert json.loads(result)[key] == 42
            assert redact(f"payload='{source}'") == f"payload='{expected}'"
            nested = redact(json.dumps(source, ensure_ascii=False))
            assert json.loads(json.loads(nested))[key] == 42
            assert nested == json.dumps(expected, ensure_ascii=False)
        for quote in ("'", '"', r'\"'):
            field = f", {quote}hour maid{quote}: ok"
            assert redact(f"note={quote}{note}{quote}{field}") == f"note={quote}{masked}{quote}{field}"


def test_nested_json_preserves_apostrophes_and_trailing_escapes(redact):
    for prefix in ("don't discard: ", 'say "hello": '):
        source = json.dumps({"note": f"{prefix}mnemonic: zzz\\", "hour": 42})
        expected = source.replace("zzz", MASK)
        for _ in range(3):
            assert redact(source) == expected
            source, expected = json.dumps(source), json.dumps(expected)


def test_raw_json_seed_strings_and_arrays_keep_following_fields(redact):
    inputs = [
        json.dumps(WORDS),
        json.dumps([", ".join(WORDS)]),
        *(json.dumps(separator.join(WORDS) + ",'") for separator in (*SEPARATORS, "\n", "\r")),
    ]
    for key, value in product(("hour maid", "hour-of-day", 'hour "maid"'), inputs):
        field = f', {json.dumps(key)} : "keep"'
        result = redact(f'{{"seed": {value}{field}}}')
        assert result.endswith(field + "}")
        assert json.loads(result)[key] == "keep"
        assert all(word not in result for word in WORDS)


def test_labels_inside_json_array_items_preserve_following_values(redact):
    suffix = ', true, "keep"]'
    for value in ("pipe, hour, maid", "pipe, hour, maid ", "'pipe', 'hour', 'maid' "):
        source = f'[{json.dumps(f"mnemonic: {value}")}{suffix}'
        result = redact(source)
        assert result.endswith(suffix)
        masked, boolean, following = json.loads(result)
        assert boolean is True
        assert following == "keep"
        assert all(word not in masked for word in ("pipe", "hour", "maid"))


def test_captured_json_closing_quotes_do_not_mask_following_syntax(redact):
    for suffix in (', true]', ', true, "keep"]', ', [true], "keep"]', ', ""]'):
        source = f'["mnemonic:"{suffix}'
        assert redact(source) == source


def test_escaped_quoted_boolean_words_in_a_serialized_note(redact):
    source = r'mnemonic: [\"alpha\", \"true\", \"doctor\", \"maid\"]'
    expected = rf'mnemonic: [\"{MASK}\", \"{MASK}\", \"{MASK}\", \"{MASK}\"]'
    note = source.replace('\\"', '"')
    assert json.loads(redact(json.dumps({"note": note}))) == {"note": expected.replace('\\"', '"')}


def test_adjacent_mnemonic_wrappers_scale_linearly():
    def elapsed(count):
        source = 'mnemonic: ' + '[alpha]' * count
        start = time.perf_counter()
        assert redact_text(source).value == 'mnemonic: ' + f'[{MASK}]' * count
        return time.perf_counter() - start

    short = min(elapsed(500) for _ in range(3))
    long = min(elapsed(2000) for _ in range(3))
    assert long < 8 * max(short, 0.001)
