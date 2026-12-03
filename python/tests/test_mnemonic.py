"""Mnemonic item boundaries beyond the shared conformance vectors."""

import json
from itertools import product

import pytest
from droidrun_redaction import redact_text

WORDS = ("pipe", "ability", "frown")
SEPARATORS = (" ", "\t", ", ", ",, ; ", "; ")
WRAPPERS = ("{}", "'{}'", '"{}"', "[{}]")
FIELDS = (' hour: ok', ',, "hour maid": "keep"', '; "hour-of-day" := ok')
MASK = "[REDACTED:mnemonic]"


@pytest.fixture(params=("compat", "strict"))
def redact(request):
    return lambda text: redact_text(text, mode=request.param).value


def test_labelled_lists_preserve_following_keys(redact):
    for separator, wrappers in product(SEPARATORS, product(WRAPPERS, repeat=3)):
        if not separator.strip() and wrappers[0] in WRAPPERS[1:3] and wrappers[1] == WRAPPERS[0]:
            continue  # A single closed quote followed by bare prose is not a list.
        words = separator.join(wrap.format(word) for wrap, word in zip(wrappers, WORDS, strict=True))
        for field in FIELDS:
            source = f"seed: {words}{field}"
            result = redact(source)
            assert result.endswith(field), source
            assert all(word not in result for word in WORDS), source


def test_ordinary_values_and_sentence_endings_preserve_following_bytes(redact):
    for field in FIELDS:
        for value in ("zzz", "nonword", "https://example.test", 'zzz "private note"'):
            assert redact(f"mnemonic: {value}{field}") == f"mnemonic: {MASK}{field}"
        for separator, punctuation in product(SEPARATORS, ".!?)…"):
            assert redact(f"seed: {separator.join(WORDS)}{punctuation}{field}") == f"seed: {MASK}{punctuation}{field}"


def test_apostrophes_after_token_characters_do_not_open_enclosing_strings(redact):
    lists = (
        "'pipe' 'hour' 'maid'",
        "'pipe, hour, maid, ability, able, about, above, absent, absorb, abstract, absurd, frown'",
    )
    for prefix, words in product(("users'", "user2'", "name_'", "don't log"), lists):
        note = f"{prefix} seed: {words}"
        masked = f"{prefix} seed: '{MASK}'"
        assert redact(note) == masked
        result = redact(json.dumps({"note": note, "hour": 42}))
        assert result == json.dumps({"note": masked, "hour": 42})
        assert json.loads(result)["hour"] == 42


def test_unclosed_initial_quote_preserves_following_field(redact):
    assert redact('mnemonic: "zzz hour: ok') == f'mnemonic: "{MASK} hour: ok'


def test_following_field_paths_are_preserved_byte_for_byte(redact):
    keys = (
        "address[city]", "[hour]", 'address["zip code"][day]', "address[city].hour",
        'address[city]."town name"', "address[city[name]]", r'address["zip\"code"]',
        "address.city", "hour-of-day", '"hour maid"', "'hour-of-day'", '["hour"]',
    )
    for key, operator in product(keys, ("=", " : ", " := ")):
        field = f", {key}{operator}Paris"
        assert redact(f"mnemonic: pipe, [maid]{field}") == f"mnemonic: {MASK}{field}"


def test_enclosing_strings_bound_mnemonic_values(redact):
    for value in ("zzz", "pipe, hour, maid"):
        note, masked = f"before mnemonic: {value}", f"before mnemonic: {MASK}"
        for key in ("hour", "hour maid", "address[city]", "hour.of-day", 'a"b'):
            source, expected = (json.dumps({"note": item, key: 42}) for item in (note, masked))
            result = redact(source)
            assert result == expected
            assert json.loads(result)[key] == 42
            assert redact(f"payload='{source}'") == f"payload='{expected}'"
            nested = redact(json.dumps(source))
            assert json.loads(json.loads(nested))[key] == 42
            assert nested == json.dumps(expected)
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


def test_raw_json_booleans_are_not_mnemonic_strings(redact):
    source = '{"seed": ["pipe", "ability", "frown", true], "hour maid":"keep"}'
    result = redact(source)
    assert json.loads(result)["seed"] == [MASK, MASK, MASK, True]
    assert result.endswith(', "hour maid":"keep"}')


def test_raw_json_seed_strings_and_arrays_keep_following_fields(redact):
    inputs = [json.dumps(WORDS), *(json.dumps(separator.join(WORDS) + ",'") for separator in SEPARATORS if separator != "\t")]
    for key, value in product(("hour maid", "hour-of-day", 'hour "maid"'), inputs):
        field = f', {json.dumps(key)} : "keep"'
        result = redact(f'{{"seed": {value}{field}}}')
        assert result.endswith(field + "}")
        assert json.loads(result)[key] == "keep"
        assert all(word not in result for word in WORDS)
