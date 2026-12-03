import { charTest, foldLower, runEnd } from '../portable.js';
import { ALGORITHMS_SPEC } from '../spec.js';

const WORDS = new Map(ALGORITHMS_SPEC.mnemonic.words.map((word, index) => [word, index]));
const PREFIX_WORD = /[A-Za-z]{3,8}(?![A-Za-z0-9_])/y;
export const isMnemonicListGap = charTest('{{MNEMONIC_LIST_GAP}}');
const isSpace = (unit: string): boolean => unit === ' ' || unit === '\t';
export const SEED_PREFIX_WORDS = 3;

export function bip39Word(word: string): number | undefined {
    return WORDS.get(foldLower(word));
}

function bip39WordEnd(value: string, start: number, limit: number): number {
    PREFIX_WORD.lastIndex = start;
    const match = PREFIX_WORD.exec(value);
    const end = PREFIX_WORD.lastIndex;
    return match !== null && end <= limit && bip39Word(match[0]) !== undefined ? end : start;
}

/** Count leading words within one item; `end` includes intervening and trailing list gaps. */
export function bip39Prefix(value: string, start: number, limit: number, max = Infinity): { count: number; end: number } {
    let end = runEnd(value, start, isSpace, limit - start);
    let count = 0;
    while (end < limit && count < max) {
        const wordEnd = bip39WordEnd(value, end, limit);
        if (wordEnd === end) break;
        end = wordEnd;
        if (++count === max) break;
        end = runEnd(value, end, isMnemonicListGap, limit - end);
    }
    return { count, end };
}

export function beginsWithBip39Words(value: string): boolean {
    return bip39Prefix(value, 0, value.length, SEED_PREFIX_WORDS).count === SEED_PREFIX_WORDS;
}

// FIPS 180-4 SHA-256 round constants. BIP39 entropy (16–32 bytes) fits one padded block.
const ROUND = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const rotate = (value: number, by: number): number => (value >>> by) | (value << (32 - by));

/** A window of a supported BIP39 size; words are their zero-based 11-bit indices. */
export function validBip39Checksum(words: readonly number[], from: number, count: number, block: Uint32Array): boolean {
    block.fill(0, 0, 16);
    const checksumBits = count / 3;
    const entropyBits = count * 11 - checksumBits;
    for (let bit = 0; bit < entropyBits; bit += 1) {
        const index = words[from + Math.floor(bit / 11)]!;
        block[bit >>> 5]! |= ((index >>> (10 - bit % 11)) & 1) << (31 - (bit & 31));
    }
    block[entropyBits >>> 5]! |= 1 << (31 - (entropyBits & 31));
    block[15] = entropyBits;
    for (let i = 16; i < 64; i += 1) {
        const x = block[i - 15]!;
        const y = block[i - 2]!;
        const s0 = rotate(x, 7) ^ rotate(x, 18) ^ (x >>> 3);
        const s1 = rotate(y, 17) ^ rotate(y, 19) ^ (y >>> 10);
        block[i] = block[i - 16]! + s0 + block[i - 7]! + s1;
    }
    let a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a;
    let e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;
    for (let i = 0; i < 64; i += 1) {
        const t1 = h + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + ((e & f) ^ (~e & g)) + ROUND[i]! + block[i]!;
        const t2 = (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    return ((a + 0x6a09e667) >>> (32 - checksumBits)) === (words[from + count - 1]! & ((1 << checksumBits) - 1));
}
