import { jsonScanFor, labelValueEnd, type JsonScan, type JsonTokens } from '../json-tokens.js';
import { placeholderEndAt } from '../placeholder.js';
import { charTest, compile, foldLower, runEnd, type Range } from '../portable.js';
import { ALGORITHMS_SPEC, type Rule } from '../spec.js';
import { bip39Word, SEED_PREFIX_WORDS, validBip39Checksum } from './bip39.js';
import { isLetter, passesLetterGuard } from './letters.js';

type MnemonicRule = Rule & { label: string; pattern: string; lineEnd: string; gapClass: string; ignoreBeforeClass: string };

const COUNTS = new Set(ALGORITHMS_SPEC.mnemonic.counts);
const MIN_WORD = Math.min(...ALGORITHMS_SPEC.mnemonic.words.map((word) => word.length));
const MIN_COUNT = Math.min(...COUNTS);
const MAX_COUNT = Math.max(...COUNTS);
const MIN_PHRASE = MIN_COUNT * (MIN_WORD + 1) - 1;
const isQuote = (unit: string | undefined): unit is '"' | "'" => unit === '"' || unit === "'";
const isSpace = (unit: string): boolean => unit === ' ' || unit === '\t';
const isLetterAt = (text: string, at: number): boolean => isLetter(text.codePointAt(at) ?? -1);
const innerApostrophe = (text: string, at: number): boolean =>
    text[at] === "'" && !passesLetterGuard(text, at) && isLetterAt(text, at + 1);
function plainEnd(text: string, start: number, limit: number): number {
    let at = start;
    while (at < limit) {
        const c = text[at]!;
        if (isSpace(c) || c === ',' || c === ';') at++;
        else if (c === '\\' && at + 1 < limit && 'tnr'.includes(text[at + 1]!)) at += 2;
        else break;
    }
    return at;
}

function wordEnd(text: string, start: number, limit: number): number {
    let at = start;
    while (at < limit && isLetterAt(text, at)) {
        at += text.codePointAt(at)! > 0xffff ? 2 : 1;
        if (at + 1 < limit && text[at] === "'" && isLetterAt(text, at + 1)) at++;
    }
    return at;
}

function followedByAssignment(text: string, end: number): boolean {
    const op = runEnd(text, end, (c) => ` \t\r\n\u2028\u2029"'\\].!?`.includes(c));
    return text[op] === ':' || text[op] === '=';
}

const WRAPPERS = `"'\\[](){}`;
const KEY_TAIL = /(?:[-.][\p{L}0-9_-]+|\."[^"\r\n]*"|["'\]]?\[(?:[^\[\]\r\n]|\[[^\]\r\n]*\])*\])*[ \t\r\n\u2028\u2029"'\\\].!?]*[:=]/uy;
const QUOTED_KEY = {
    '"': /(?:[^"\\\r\n\u2028\u2029]|\\(?:"(?![ \t]*[,;])|[^"\r\n]))*?\\*"[ \t\r\n\u2028\u2029]*[:=]/y,
    "'": /(?:[^'"\\\r\n\u2028\u2029]|\\(?:'(?![ \t]*[,;])|[^'"\r\n]))*?\\*'[ \t\r\n\u2028\u2029]*[:=]/y,
};
// Whole JSON keys are exact. Heuristic raw-text lookahead has a fixed window per candidate.
const KEY_LOOKAHEAD = 256;
type JsonBoundaries = {
    scan: JsonTokens;
    keyStarts: Set<number>;
    stringEnds: Set<number>;
    booleanStarts: Set<number>;
};

/** A keyed atom may contain nonwords, but extension words must terminate at a gap or punctuation. */
function scanWords(text: string, start: number, limit: number, parts: Range[], atLabel: (at: number) => boolean,
    json: JsonBoundaries | null): void {
    let at = start;
    while (at < limit) {
        let prior = text[at - 1];
        let plain = plainEnd(text, at, limit);
        while (plain < limit && WRAPPERS.includes(text[plain]!)) {
            if (json?.keyStarts.has(plain)) return;
            prior = text[plain];
            plain = plainEnd(text, plain + 1, limit);
        }
        at = plain;
        if (at >= limit || json?.booleanStarts.has(at) || atLabel(at)) break;
        const end = wordEnd(text, at, limit);
        const word = text.slice(at, end);
        if (bip39Word(word) === undefined) break;
        const next = text[end];
        if (end < limit && plainEnd(text, end, limit) === end && !WRAPPERS.includes(next!) && !'.!?…'.includes(next!)) break;
        if (next === '.' && /[\p{L}0-9_]/u.test(text[end + 1] ?? '')) break;
        KEY_TAIL.lastIndex = 0;
        const key = isQuote(prior) ? QUOTED_KEY[prior] : undefined;
        if (key) key.lastIndex = 0;
        if (followedByAssignment(text, end) || (next !== undefined && `.-[]"'`.includes(next)
            && KEY_TAIL.test(text.slice(end, end + KEY_LOOKAHEAD)))
            || key?.test(text.slice(at, at + KEY_LOOKAHEAD))) break;
        parts.push([at, end]);
        at = end;
    }
}

/** Ordinary named values may start with non-BIP39 text (URLs, backup names, etc.). */
function ordinaryEnd(text: string, start: number, limit: number, atLabel: (at: number) => boolean): number {
    let at = start;
    let end = start;
    while (at < limit) {
        const from = at;
        if (from !== start && atLabel(from)) break;
        while (at < limit) {
            const c = text[at]!;
            if (isSpace(c) || ',;{}[]()"\\'.includes(c) || (c === "'" && !innerApostrophe(text, at))) break;
            if (from !== start && ':='.includes(c)) break;
            at++;
        }
        if (at === from || (from !== start && (text[at] === '[' || followedByAssignment(text, at)))) break;
        end = at;
        at = runEnd(text, at, isSpace, limit - at);
    }
    return end;
}

/** Count BIP39 words from `start` (space/tab separated) up to `cap + 1`: the count and the end. */
function bip39Run(text: string, start: number, limit: number, cap: number): [number, number] {
    let at = start;
    let end = start;
    let count = 0;
    while (at < limit && count <= cap) {
        const stop = wordEnd(text, at, limit);
        if (stop === at || bip39Word(text.slice(at, stop)) === undefined) break;
        count++;
        end = stop;
        at = runEnd(text, stop, isSpace, limit - stop);
        if (at === stop) break;
    }
    return [count, end];
}

/**
 * A supported-length BIP39 run that ends a sentence (`.`, `!` or `?`). The sentence after it must start with
 * a word and not with another phrase-sized BIP39 run, or must not exist. Returns the end of the run, or -1.
 */
function sentenceEnd(text: string, start: number, limit: number): number {
    const [count, end] = bip39Run(text, start, limit, MAX_COUNT);
    const mark = end < limit ? text[end]! : '';
    if (!COUNTS.has(count) || mark === '' || !'.!?'.includes(mark)) return -1;
    const next = runEnd(text, end + 1, isSpace, limit - end - 1);
    if (next >= limit) return end;
    if (next === end + 1 || wordEnd(text, next, limit) === next) return -1;
    return bip39Run(text, next, limit, MIN_COUNT)[0] < MIN_COUNT ? end : -1;
}

/** A sentence mark right after preserved placeholders ends the value: redacted output stays stable. */
function marksSentence(text: string, at: number, limit: number): boolean {
    if (!'.!?'.includes(text[at]!)) return false;
    return at + 1 >= limit || isSpace(text[at + 1]!);
}

export function prepareMnemonic(rule: MnemonicRule) {
    const label = compile(rule.label, 'g');
    const nextLabel = compile(rule.label, 'y');
    const token = compile(rule.pattern, 'g');
    const newline = compile(rule.lineEnd, 'g');
    const isGap = charTest(rule.gapClass);
    const blocksBefore = charTest(rule.ignoreBeforeClass);

    return (text: string, selected: readonly Readonly<Range>[], scanJson?: JsonScan): Range[] => {
        const ranges: Range[] = [];
        const atLabel = (at: number): boolean => {
            nextLabel.lastIndex = at;
            return nextLabel.test(text);
        };
        let lineEnd = -1;
        let queryEnd = -1;
        let nextSelected = 0;
        let json: JsonBoundaries | null | undefined;
        let match: RegExpExecArray | null;
        label.lastIndex = 0;
        while ((match = label.exec(text)) !== null) {
            if (match.index > 0 && blocksBefore(text[match.index - 1] as string)) continue;
            if (json === undefined) {
                json = null;
                const scan = (scanJson ?? jsonScanFor(text))();
                if (scan) {
                    json = { scan, keyStarts: new Set(), stringEnds: new Set(), booleanStarts: new Set() };
                    for (const token of scan.tokens) {
                        if (token.kind === 'boolean') json.booleanStarts.add(token.start);
                        if (token.kind !== 'string') continue;
                        const after = runEnd(text, token.end, (c) => ' \t\r\n'.includes(c));
                        if (text[after] === ':') json.keyStarts.add(token.start);
                        json.stringEnds.add(token.end - 1);
                    }
                }
            }
            let start = label.lastIndex;
            if (lineEnd < start) {
                newline.lastIndex = start;
                lineEnd = newline.exec(text)?.index ?? text.length;
            }
            const seed = /^(?:seed|"seed"|'seed')$/.test(foldLower(match[1]!));
            const valueStart = start;
            while (true) {
                let next = placeholderEndAt(text, start);
                if (seed) {
                    while (selected[nextSelected] !== undefined && selected[nextSelected]![1] <= start) nextSelected++;
                    const span = selected[nextSelected];
                    if (span?.[0] === start && span[1] <= lineEnd) next = Math.max(next, span[1]);
                }
                if (next === -1 || next > lineEnd) break;
                start = next;
            }
            const before = text[match.index - 1];
            const query = before === '?' || before === '&';
            const quote = match[2];
            let limit = lineEnd;
            if (query) {
                if (queryEnd < start) {
                    queryEnd = start;
                    while (queryEnd < limit && text[queryEnd] !== '&' && text[queryEnd] !== '#') queryEnd++;
                }
                limit = queryEnd;
            }
            if (json) limit = Math.min(limit, labelValueEnd(text, json.scan, match.index));
            const afterLabel = match[0].slice(match[1]!.length).trimStart();
            const jsonKey = match[1]!.startsWith('"') && afterLabel[0] === ':' && afterLabel[1] !== '=';
            const parts: Range[] = [];
            let extraWords = 0;
            if (start >= limit || json?.booleanStarts.has(start) || (jsonKey && quote === undefined
                && /^(?:[0-9{\-]|null(?=[ \t\r\n,}\]]|$))/.test(text.slice(start, start + 6)))) continue;
            if (quote !== undefined && !json?.stringEnds.has(valueStart - 1)) {
                // Only the first value uses the keyed quote form. Later quotes are gaps.
                let close = start;
                while (close < limit) {
                    const c = text[close];
                    if (c === '\\') { close = Math.min(close + 2, limit); continue; }
                    if (c === '"' || (c === quote && !innerApostrophe(text, close))) break;
                    close++;
                }
                const end = text[close] === quote ? close : ordinaryEnd(text, start, close, atLabel);
                let trimmed = end;
                while (trimmed > start && text[trimmed - 1] === '\\') trimmed--;
                if (seed) {
                    scanWords(text, start, trimmed, parts, atLabel, json);
                    extraWords = Math.max(0, parts.length - 1);
                    if (!parts.length) trimmed = start;
                    parts.length = 0;
                }
                if (runEnd(text, start, isSpace, trimmed - start) < trimmed) parts.push([start, trimmed]);
                if (text[close] === quote) start = close + 1;
                else start = end;
            } else if (quote === undefined && !seed && !WRAPPERS.includes(text[start]!) && plainEnd(text, start, limit) === start) {
                if (start > valueStart && marksSentence(text, start, limit)) continue;
                const sentence = sentenceEnd(text, start, limit);
                let end = sentence >= 0 ? sentence : ordinaryEnd(text, start, limit, atLabel);
                const first = wordEnd(text, start, limit);
                if (bip39Word(text.slice(start, first)) !== undefined) {
                    while (end > start && ' \t.!?…'.includes(text[end - 1]!)) end--;
                }
                if (end > start) { parts.push([start, end]); start = end; }
            }
            scanWords(text, start, limit, parts, atLabel, json);
            if (parts.length + extraWords >= (seed ? SEED_PREFIX_WORDS : 1)) {
                let [from, to] = parts[0]!;
                for (let i = 1; i < parts.length; i++) {
                    const [next, end] = parts[i]!;
                    if (plainEnd(text, to, next) !== next) {
                        ranges.push([from, to]);
                        from = next;
                    }
                    to = end;
                }
                ranges.push([from, to]);
                label.lastIndex = to;
            }
        }
        if (text.length < MIN_PHRASE) return ranges;

        // A non-token, non-gap unit models a replacement without moving any offsets.
        if (selected.length || ranges.length) {
            const parts: string[] = [];
            let cursor = 0;
            let other = 0;
            let keyed = 0;
            while (other < selected.length || keyed < ranges.length) {
                const nextOther = selected[other];
                const nextKeyed = ranges[keyed];
                const [start, end] = nextOther !== undefined && (nextKeyed === undefined || nextOther[0] <= nextKeyed[0])
                    ? selected[other++]! : ranges[keyed++]!;
                if (end <= cursor) continue;
                const from = Math.max(cursor, start);
                parts.push(text.slice(cursor, from), '\0'.repeat(end - from));
                cursor = end;
            }
            parts.push(text.slice(cursor));
            text = parts.join('');
        }

        const words: number[] = [];
        const spans: Range[] = [];
        let block: Uint32Array | undefined;
        function flush(): void {
            if (COUNTS.has(words.length)) ranges.push([spans[0]![0], spans[words.length - 1]![1]]);
            else if (words.length > MIN_COUNT) {
                block ??= new Uint32Array(64);
                for (let start = 0; start + MIN_COUNT <= words.length; start += 1) {
                    for (const count of COUNTS) {
                        if (start + count <= words.length && validBip39Checksum(words, start, count, block)) {
                            ranges.push([spans[start]![0], spans[start + count - 1]![1]]);
                        }
                    }
                }
            }
            words.length = spans.length = 0;
        }
        token.lastIndex = 0;
        while ((match = token.exec(text)) !== null) {
            const word = match[0];
            const index = word.length >= MIN_WORD && word.length <= 8 ? bip39Word(word) : undefined;
            const end = spans.at(-1)?.[1];
            if (end !== undefined && (index === undefined || runEnd(text, end, isGap) !== match.index)) flush();
            if (index === undefined) continue;
            words.push(index);
            spans.push([match.index, token.lastIndex]);
        }
        flush();
        return ranges;
    };
}
