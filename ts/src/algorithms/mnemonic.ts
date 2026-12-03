import { placeholderEndAt } from '../placeholder.js';
import { charTest, compile, foldLower, runEnd, type Range } from '../portable.js';
import { ALGORITHMS_SPEC, type Rule } from '../spec.js';
import { bip39Word, isMnemonicListGap, SEED_PREFIX_WORDS, validBip39Checksum } from './bip39.js';
import { isLetter, passesLetterGuard } from './letters.js';

type MnemonicRule = Rule & { label: string; pattern: string; lineEnd: string; gapClass: string; ignoreBeforeClass: string };

const COUNTS = new Set(ALGORITHMS_SPEC.mnemonic.counts);
const MIN_WORD = Math.min(...ALGORITHMS_SPEC.mnemonic.words.map((word) => word.length));
const MIN_COUNT = Math.min(...COUNTS);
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

/** Find the initial value's closer, or a hard stop, preserving any preceding backslashes. */
function initialQuoteEnd(text: string, start: number, limit: number, quote: string): number {
    let slash = start;
    for (let at = start; at < limit; at++) {
        const c = text[at];
        if ((at - slash) % 2 === 0 && ((c === quote && !innerApostrophe(text, at)) || c === '"')) return slash;
        if (c !== '\\') slash = at + 1;
    }
    return limit;
}

function followedByAssignment(text: string, end: number): boolean {
    const op = runEnd(text, end, (c) => ` \t\r\n\u2028\u2029"'].!?`.includes(c));
    return text[op] === ':' || text[op] === '=';
}

function cleanWordEnd(text: string, end: number, limit: number): boolean {
    // Sentence punctuation terminates a word, but cannot introduce a key suffix such as `.1` or `-:`.
    const next = runEnd(text, end, (c) => '.!?)…'.includes(c), limit - end);
    const unit = text[next];
    if (unit === '\\' && isQuote(text[runEnd(text, next, (c) => c === '\\', limit - next)])) return true;
    return next === limit || unit === ']' || unit === '}' || isQuote(unit) || plainEnd(text, next, limit) > next;
}

/** Append only complete BIP39 items. A rejected quoted item contributes no words. */
function scanItems(text: string, start: number, limit: number, parts: Range[],
    insideQuote: boolean, atLabel: (at: number) => boolean, bareOnly = false): void {
    let at = start;
    while (at < limit) {
        const gap = at;
        at = plainEnd(text, at, limit);
        if (at === limit) break;
        const quote = text[at];
        if (bareOnly && (isQuote(quote) || quote === '[' || quote === ']')) break;
        if (quote === '[' || quote === ']') { at++; continue; }
        if (!isQuote(quote)) {
            const end = wordEnd(text, at, limit);
            const word = text.slice(at, end);
            const prior = text[gap - 1];
            if (bip39Word(word) === undefined || (!insideQuote && (word === 'true' || word === 'false')
                    && (prior === '"' || prior === '[' || prior === ']'))
                || !cleanWordEnd(text, end, limit) || followedByAssignment(text, end) || atLabel(at)) break;
            parts.push([at, end]);
            at = end;
            continue;
        }
        if (at === gap && !(at === start && parts.length === 0) && text[at - 1] !== '[') {
            if (quote === '"') break;
            at++;
            continue;
        }
        const before = parts.length;
        let word = plainEnd(text, at + 1, limit);
        while (word < limit && text[word] !== quote) {
            const end = wordEnd(text, word, limit);
            if (bip39Word(text.slice(word, end)) === undefined) break;
            parts.push([word, end]);
            word = plainEnd(text, end, limit);
        }
        // A quote followed immediately by word content is an opener, not this item's closer.
        if (parts.length === before || word === limit || text[word] !== quote || isLetterAt(text, word + 1)
            || /[0-9_]/.test(text[word + 1] ?? '') || followedByAssignment(text, word + 1)) {
            parts.length = before;
            break;
        }
        at = word + 1;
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
            if (isSpace(c) || ',;{}[]"\\'.includes(c) || (c === "'" && !innerApostrophe(text, at))) break;
            if (from !== start && ':='.includes(c)) break;
            at++;
        }
        if (at === from || (from !== start && (text[at] === '[' || followedByAssignment(text, at)))) break;
        end = at;
        at = runEnd(text, at, isSpace, limit - at);
    }
    return end;
}

export function prepareMnemonic(rule: MnemonicRule) {
    const label = compile(rule.label, 'g');
    const nextLabel = compile(rule.label, 'y');
    const token = compile(rule.pattern, 'g');
    const newline = compile(rule.lineEnd, 'g');
    const isGap = charTest(rule.gapClass);
    const blocksBefore = charTest(rule.ignoreBeforeClass);

    return (text: string, selected: readonly Readonly<Range>[], extension: boolean, strings?: readonly Range[]): Range[] => {
        const ranges: Range[] = [];
        const atLabel = (at: number): boolean => {
            nextLabel.lastIndex = at;
            return nextLabel.test(text);
        };
        let lineEnd = -1;
        let queryEnd = -1;
        let nextSelected = 0;
        let nextString = 0;
        let match: RegExpExecArray | null;
        label.lastIndex = 0;
        while ((match = label.exec(text)) !== null) {
            if (match.index > 0 && blocksBefore(text[match.index - 1] as string)) continue;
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
            if (start !== valueStart && `,}];"'`.includes(text[start] ?? '}')) continue;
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
            const afterLabel = match[0].slice(match[1]!.length).trimStart();
            const jsonKey = match[1]!.startsWith('"') && afterLabel[0] === ':' && afterLabel[1] !== '=';
            while (strings?.[nextString] && strings[nextString]![1] <= match.index) nextString++;
            const enclosing = strings?.[nextString];
            if (enclosing && enclosing[0] <= match.index) {
                limit = Math.min(limit, enclosing[1]);
                if (start >= limit) continue;
            } else if (!strings && before === '"' && text[match.index - 2] !== '\\' && !isQuote(match[1]![0])) {
                // The local bound for text that is not a complete JSON document.
                limit = initialQuoteEnd(text, match.index, limit, '"');
                if (start >= limit) continue;
            }
            const parts: Range[] = [];
            let extraWords = 0;
            if (quote !== undefined) {
                const close = initialQuoteEnd(text, start, limit, quote);
                const delimiter = runEnd(text, close, (c) => c === '\\', limit - close);
                const closed = delimiter < limit && text[delimiter] === quote;
                if (seed || !closed) scanItems(text, start, close, parts, true, atLabel);
                if (closed && (seed ? parts.length > 0 : runEnd(text, start, isSpace, close - start) < close)) {
                    if (seed) extraWords = parts.length - 1;
                    parts.length = 0;
                    parts.push([start, close]);
                    if (extension && !(jsonKey && quote === '"')) scanItems(text, delimiter + 1, limit, parts, false, atLabel);
                } else {
                    // Without a confirmed closing quote, do not replace across the rest of the line.
                    if (!seed && !closed && parts.length === 0) {
                        const end = ordinaryEnd(text, start, close, atLabel);
                        if (end > start) parts.push([start, end]);
                    }
                }
            } else {
                if (jsonKey && /^(?:[0-9{\-]|(?:true|false|null)(?=[ \t\r\n,}\]]|$))/.test(text.slice(start, start + 6))) continue;
                const first = wordEnd(text, start, limit);
                if (!seed && !isMnemonicListGap(text[start] ?? '') && bip39Word(text.slice(start, first)) === undefined) {
                    const end = ordinaryEnd(text, start, limit, atLabel);
                    if (end > start) parts.push([start, end]);
                }
                if (extension || !parts.length) scanItems(text, parts.at(-1)?.[1] ?? start, limit, parts, false, atLabel, !extension);
            }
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
