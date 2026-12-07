"""The public key verdict (SPEC section 6) and the logging-filter use of it."""

import pytest
from droidrun_redaction import is_secret_key_name, key_verdict, redact_json


@pytest.mark.parametrize(
    ("key", "verdict"),
    [
        ("password", "any"),
        ("pin", "any"),
        ("x-auth-token", "any"),
        ("apiKey", "any"),
        ("tokens", "string"),
        ("max_tokens", "string"),
        ("prompt_tokens", "string"),
        ("secretary", "none"),
        ("name", "none"),
        ("", "none"),
        ("password=[REDACTED:generic-keyword]", "any"),
        ("[REDACTED:generic-keyword]", "none"),
    ],
)
def test_key_verdict(key, verdict):
    assert key_verdict(key) == verdict


def test_the_verdict_agrees_with_is_secret_key_name():
    for key in ["password", "tokens", "max_tokens", "name", "Set-Cookie", "ABc", "APIKey"]:
        assert (key_verdict(key) != "none") is is_secret_key_name(key)


def test_padded_multiline_seed_has_string_verdict():
    seed = " " * 256 + "abandon " * 5 + "abandon\n" + "abandon " * 5 + "about"
    assert key_verdict("seed", seed) == "string"
    assert redact_json({"seed": seed}).value == {"seed": "[REDACTED:key-context]"}


def test_standalone_verdict_protects_seed_words_beyond_the_input_limit():
    seed = " " * 4_000_000 + "abandon " * 11 + "about"
    assert key_verdict("seed", seed) == "string"


def test_oversized_seed_without_a_confirmed_prefix_fails_closed():
    seed = "😀" * 2_000_000 + "1"
    assert key_verdict("seed", seed) == "string"


def test_non_mnemonic_seed_at_the_input_limit_stays_visible():
    seed = " " * 3_999_996 + "1234"
    assert key_verdict("seed", seed) == "none"


def test_seed_probe_preserves_a_larger_explicit_json_budget():
    seed = " " * 4_000_000 + "pipe, hour, maid"
    assert redact_json({"seed": seed}, mode="compat", max_chars=len(seed)).value == {
        "seed": "[REDACTED:key-context]"
    }


def test_a_logging_filter_replaces_strings_and_keeps_counts():
    record = {"user": "u1", "api_key": "k-123", "max_tokens": 100, "prompt_tokens": 12, "pin": 4321}
    out = redact_json(record).value
    assert out == {
        "user": "u1",
        "api_key": "[REDACTED:key-context]",
        "max_tokens": 100,
        "prompt_tokens": 12,
        "pin": "[REDACTED:key-context]",
    }
