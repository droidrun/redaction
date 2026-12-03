"""Mnemonic item boundaries beyond the shared conformance vectors."""

import json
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


def test_quoted_boolean_is_a_mnemonic_word(redact):
    assert redact('mnemonic: pipe, ", true", "maid"') == f'mnemonic: {MASK}, ", {MASK}", "{MASK}"'


def test_following_key_can_end_with_punctuation(redact):
    assert redact('mnemonic: pipe, hour. : ok') == f'mnemonic: {MASK}, hour. : ok'


def test_bare_boolean_after_serialized_string_stays_visible(redact):
    result = redact('["before mnemonic: pipe ", true, "keep"]')
    assert result == f'["before mnemonic: {MASK} ", true, "keep"]'
    assert json.loads(result)[1] is True


def test_bare_boolean_at_start_of_mnemonic_array_stays_visible(redact):
    result = redact('{"mnemonic":[true,"pipe"]}')
    assert json.loads(result) == {"mnemonic": [True, "pipe"]}


def test_bare_boolean_after_nested_array_stays_visible(redact):
    result = redact('{"mnemonic":[["pipe"], true]}')
    assert json.loads(result) == {"mnemonic": [[MASK], True]}


def test_punctuation_only_sibling_does_not_hide_final_seed_word(redact):
    result = redact('{"seed":["pipe","hour","maid"],"_":0}')
    assert json.loads(result) == {"seed": [MASK, MASK, MASK], "_": 0}


def test_ordinary_value_does_not_open_an_adjacent_quote(redact):
    assert redact('mnemonic: zzz"pipe"') == f'mnemonic: {MASK}"pipe"'


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('seed: ", true, true, true"', f'seed: "{MASK}"'),
        ('seed: "[true] hour maid"', f'seed: "{MASK}"'),
        ('seed: "pipe hour maid"tag', f'seed: "{MASK}"{MASK}'),
    ],
)
def test_confirmed_quoted_seed_masks_the_whole_value(redact, source, expected):
    assert redact(source) == expected


def test_prefixed_note_ending_at_label_preserves_other_json_fields(redact):
    source = '{"note":"about mnemonic:","status":"keep"}'
    assert redact(source) == source


def test_label_at_start_of_json_string_stays_within_that_string(redact):
    result = redact('["mnemonic: pipe ", true, ", "]')
    assert json.loads(result) == [f"mnemonic: {MASK} ", True, ", "]
    assert redact('["mnemonic:", ""]') == '["mnemonic:", ""]'


def test_json_retry_preserves_punctuation_only_following_string(redact):
    result = redact('["before mnemonic: pipe ", true, ", "]')
    assert json.loads(result) == [f"before mnemonic: {MASK} ", True, ", "]


@pytest.mark.parametrize("mode", ("compat", "strict"))
@pytest.mark.parametrize("tier", ("standard", "full"))
@pytest.mark.parametrize("depth", (0, 1100))
def test_json_retry_fails_closed_when_hit_is_outside_a_string(mode, tier, depth):
    source = "[" * depth + '{"password":123456789}' + "]" * depth
    result = redact_text(source, mode=mode, tier=tier)
    assert result.value == '"[REDACTED:error]"'
    assert dict(result.hits) == {"error": 1}


def test_deep_invalid_json_does_not_trigger_json_retry():
    source = "[" * 1100 + '{"password":123456789}' + "]" * 1099
    result = redact_text(source)
    assert result.value == source.replace("123456789", "[REDACTED:generic-keyword]")


def test_following_json_key_can_have_a_colon_on_the_next_line(redact):
    source = '{"mnemonic":[],"hour"\n:42}'
    assert redact(source) == source


def test_bare_boolean_with_no_preceding_quote_is_a_seed_word(redact):
    assert redact("seed: pipe hour true maid") == f"seed: {MASK}"
    assert redact('seed: "pipe" hour true maid') == f'seed: "{MASK}" {MASK}'


def test_labelled_lists_preserve_following_keys(redact):
    for separator, wrappers in product(SEPARATORS, product(WRAPPERS, repeat=3)):
        words = separator.join(wrap.format(word) for wrap, word in zip(wrappers, WORDS, strict=True))
        for field in FIELDS:
            source = f"seed: {words}{field}"
            result = redact(source)
            assert result.endswith(field), source
            assert all(word not in result for word in WORDS), source


def test_ordinary_values_and_sentence_endings_preserve_following_bytes(redact):
    for field in FIELDS:
        for value in ("zzz", "nonword", "https://example.test", "O'Brien family backup"):
            assert redact(f"mnemonic: {value}{field}") == f"mnemonic: {MASK}{field}"
        for separator, punctuation in product(SEPARATORS, ".!?)…"):
            assert redact(f"seed: {separator.join(WORDS)}{punctuation}{field}") == f"seed: {MASK}{punctuation}{field}"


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


def test_unclosed_initial_quote_preserves_following_field(redact):
    assert redact('mnemonic: "pipe hour: ok') == f'mnemonic: "{MASK} hour: ok'


def test_following_field_paths_are_preserved_byte_for_byte(redact):
    keys = (
        "address[city]", "[hour]", 'address["zip code"][day]', "address[city].hour",
        'address[city]."town name"', "address[city[name]]", r'address["zip\"code"]',
        "address.city", "hour-of-day", '"hour maid"', "'hour-of-day'", '["hour"]',
    )
    for key, operator in product(keys, ("=", " : ", " := ")):
        field = f", {key}{operator}Paris"
        assert redact(f"mnemonic: pipe, [maid]{field}") == f"mnemonic: {MASK}, [{MASK}]{field}"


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


def test_raw_json_booleans_are_not_mnemonic_strings(redact):
    source = '{"seed": ["pipe", "ability", "frown", true], "hour maid":"keep"}'
    result = redact(source)
    assert json.loads(result)["seed"] == [MASK, MASK, MASK, True]
    assert result.endswith(', "hour maid":"keep"}')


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
