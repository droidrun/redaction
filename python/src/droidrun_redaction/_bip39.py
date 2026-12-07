"""Word lookup and checksum for the pinned English BIP39 list (SPEC 4.25)."""

import re
from hashlib import sha256

from ._patterns import run_end, run_pattern
from ._spec import ALGORITHMS

WORDS = {word: index for index, word in enumerate(ALGORITHMS["mnemonic"]["words"])}
SEED_PREFIX_WORDS = 3
_PREFIX_WORD = re.compile(r"[A-Za-z]{3,8}(?![A-Za-z0-9_])")
_SPACE = run_pattern(r"[ \t\r\n\u2028\u2029]")
_LIST_GAP = run_pattern(r"(?:{{MNEMONIC_LIST_GAP}}|[\r\n\u2028\u2029])")


def begins_with_bip39_words(value: str, limit: int | None) -> bool:
    # All accepted prefix units are ASCII, so code point offsets here are also UTF-16 offsets.
    stop = len(value) if limit is None else min(len(value), limit)
    at = run_end(_SPACE, value, 0, stop)
    for count in range(SEED_PREFIX_WORDS):
        # One unit beyond the limit can establish a complete token boundary.
        word = _PREFIX_WORD.match(value, at, stop + 1)
        if word is None or word.end() > stop or word.group().lower() not in WORDS:
            return False
        if count + 1 < SEED_PREFIX_WORDS:
            at = run_end(_LIST_GAP, value, word.end(), stop - word.end())
    return True


def valid_bip39_checksum(words: list[int], start: int, count: int) -> bool:
    bits = 0
    for index in range(start, start + count):
        bits = (bits << 11) | words[index]
    checksum = count // 3
    entropy = (bits >> checksum).to_bytes((count * 11 - checksum) // 8, "big")
    return sha256(entropy).digest()[0] >> (8 - checksum) == bits & ((1 << checksum) - 1)
