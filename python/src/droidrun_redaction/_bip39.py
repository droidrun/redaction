"""Word lookup and checksum for the pinned English BIP39 list (SPEC 4.25)."""

import re
from hashlib import sha256

from ._patterns import run_end, run_pattern
from ._spec import ALGORITHMS

WORDS = {word: index for index, word in enumerate(ALGORITHMS["mnemonic"]["words"])}
SEED_PREFIX_WORDS = 3
_PREFIX_WORD = re.compile(r"[A-Za-z]{3,8}(?![A-Za-z0-9_])")
_SPACE = run_pattern(r"[ \t]")
LIST_GAP = run_pattern("{{MNEMONIC_LIST_GAP}}")


def bip39_prefix(value: str, start: int, limit: int, max_words: int | None = None) -> tuple[int, int]:
    """End and word count of a leading BIP39 run, including trailing list gaps unless capped."""
    end = run_end(_SPACE, value, start, limit - start)
    count = 0
    while end < limit:
        # One unit beyond the limit can establish a complete token boundary.
        word = _PREFIX_WORD.match(value, end, limit + 1)
        if word is None or word.end() > limit or word.group().lower() not in WORDS:
            break
        end = word.end()
        count += 1
        if count == max_words:
            break
        end = run_end(LIST_GAP, value, end, limit - end)
    return end, count


def begins_with_bip39_words(value: str, limit: int | None) -> bool:
    # All accepted prefix units are ASCII, so code point offsets here are also UTF-16 offsets.
    stop = len(value) if limit is None else min(len(value), limit)
    return bip39_prefix(value, 0, stop, SEED_PREFIX_WORDS)[1] == SEED_PREFIX_WORDS


def valid_bip39_checksum(words: list[int], start: int, count: int) -> bool:
    bits = 0
    for index in range(start, start + count):
        bits = (bits << 11) | words[index]
    checksum = count // 3
    entropy = (bits >> checksum).to_bytes((count * 11 - checksum) // 8, "big")
    return sha256(entropy).digest()[0] >> (8 - checksum) == bits & ((1 << checksum) - 1)
