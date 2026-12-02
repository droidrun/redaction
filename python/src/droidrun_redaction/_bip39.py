"""Word lookup and checksum for the pinned English BIP39 list (SPEC 4.25)."""

import re
from hashlib import sha256

from ._spec import ALGORITHMS

WORDS = {word: index for index, word in enumerate(ALGORITHMS["mnemonic"]["words"])}
_PREFIX = re.compile(r"[ \t]*([A-Za-z]{3,8})[ \t]+([A-Za-z]{3,8})[ \t]+([A-Za-z]{3,8})(?![A-Za-z0-9_])")


def begins_with_bip39_words(value: str, start: int = 0) -> bool:
    match = _PREFIX.match(value, start)
    return match is not None and all(word.lower() in WORDS for word in match.groups())


def valid_bip39_checksum(words: list[int], start: int, count: int) -> bool:
    bits = 0
    for index in range(start, start + count):
        bits = (bits << 11) | words[index]
    checksum = count // 3
    entropy = (bits >> checksum).to_bytes((count * 11 - checksum) // 8, "big")
    return sha256(entropy).digest()[0] >> (8 - checksum) == bits & ((1 << checksum) - 1)
