import { placeholderEndAt } from '../placeholder.js';
import { charTest, compile, foldLower, runEnd, type CharTest, type Range } from '../portable.js';
import { ALGORITHMS_SPEC, type Rule } from '../spec.js';
import { bip39Prefix, bip39Word, isMnemonicListGap, SEED_PREFIX_WORDS, validBip39Checksum } from './bip39.js';
import { closingQuote } from './closing-quote.js';

type MnemonicRule = Rule & { label: string; pattern: string; lineEnd: string; gapClass: string; ignoreBeforeClass: string };

const COUNTS = new Set(ALGORITHMS_SPEC.mnemonic.counts);
const MIN_WORD = Math.min(...ALGORITHMS_SPEC.mnemonic.words.map((word) => word.length));
const MIN_COUNT = Math.min(...COUNTS);
const MIN_PHRASE = MIN_COUNT * (MIN_WORD + 1) - 1;
const isQuote = (unit: string): boolean => unit === '"' || unit === "'";
const isValueStop = (unit: string): boolean => ',}];'.includes(unit);

/** Record the enclosing string only at label starts. Later closers fill the shared bounds. */
function enclosingStrings(text: string, label: RegExp) {
    type Frame = { key: number; layer: number; end: number };
    const bounds = new Map<number, Frame>();
    const stack: Frame[] = [];
    const active = new Map<number, Frame>(); // two quote styles per escape layer
    const syntax = /\\+|["'\r\n\u2028\u2029]/g;
    label.lastIndex = 0;
    let match = label.exec(text);
    let event: RegExpExecArray | null;
    while ((match || stack.length) && (event = syntax.exec(text)) !== null) {
        const start = event.index;
        let quote = event[0];
        let layer = 0;
        if (quote[0] === '\\') {
            // Each serialization doubles the original slash run and adds one escape.
            for (let n = quote.length; n % 2; n = (n - 1) / 2) layer++;
            quote = text[syntax.lastIndex] ?? '';
            if (!isQuote(quote)) continue;
            syntax.lastIndex++;
        }
        while (match && match.index < syntax.lastIndex) {
            const frame = stack.at(-1);
            if (frame) bounds.set(match.index, frame);
            match = label.exec(text);
        }
        const newline = !isQuote(quote);
        const key = 2 * layer + Number(quote === "'");
        const closing = newline ? undefined : active.get(key);
        if (newline || closing) {
            while (stack.length) {
                const frame = stack.pop()!;
                frame.end = start;
                active.delete(frame.key);
                if (frame === closing) break;
            }
        } else if (layer >= (stack.at(-1)?.layer ?? 0)
            && (quote !== "'" || !/[A-Za-z0-9_]/.test(text[start - 1] ?? ''))) {
            const frame = { key, layer, end: text.length };
            stack.push(frame);
            active.set(key, frame);
        }
    }
    return bounds;
}

/** Read adjacent path components as one possible key, not individual mnemonic list items. */
function fieldPathEnd(text: string, at: number, limit: number, isGap: CharTest): number {
    const bare = (c: string) => !isMnemonicListGap(c) && !'.{}:='.includes(c);
    function atom(from: number): number {
        if (!isQuote(text[from] ?? '')) return runEnd(text, from, bare, limit - from);
        const close = closingQuote(text, from + 1, text[from]!, 0, limit);
        return close < 0 ? from : runEnd(text, close, (c) => c === '\\', limit - close) + 1;
    }
    let end = atom(at);
    let depth = 0;
    while (end < limit) {
        if (text[end] === '[') {
            depth++;
            end = atom(runEnd(text, end + 1, isGap, limit - end - 1));
        } else if (text[end] === '.') {
            end = atom(end + 1);
        } else if (depth > 0) {
            const close = runEnd(text, end, isGap, limit - end);
            if (close >= limit || text[close] !== ']') break;
            depth--;
            end = close + 1;
        } else break;
    }
    return end;
}

/** Scan whole quoted items or bare tokens, never interpreting the punctuation inside a quoted item. */
function keyedRanges(
    text: string, start: number, limit: number, initialQuote: string | undefined, jsonKey: boolean,
    seed: boolean, isGap: CharTest,
): Range[] {
    // Necessary (not sufficient): even ignoring wrappers, three leading words must be possible.
    // This bounded-word probe stops at an assignment operator; rejected labels never seek a value end.
    if (seed && bip39Prefix(text, runEnd(text, start, isMnemonicListGap, limit - start), limit, SEED_PREFIX_WORDS).count < SEED_PREFIX_WORDS) return [];
    const parts: Range[] = [];
    const jsonArray = jsonKey && initialQuote === undefined && text[start] === '[';
    let depth = 0;
    let maxDepth = 0;
    let count = 0;
    let at = start;
    let end = start;
    let list = false;
    let ordinary = false;
    let checkedThrough = start;
    let lastQuote: string | undefined;
    while (at < limit) {
        const unit = text[at]!;
        const firstQuote = at === start && initialQuote !== undefined;
        if (!firstQuote && isGap(unit)) { at = runEnd(text, at, isGap, limit - at); continue; }
        const quote = firstQuote ? initialQuote : isQuote(unit) ? unit : undefined;
        if (!firstQuote && quote !== undefined && at > start && text[at - 1] === '\\') {
            let slash = at - 1;
            while (slash > start && text[slash - 1] === '\\') slash--;
            if ((at - slash) % 2 !== 0) break;
        }
        if (at > start && at >= checkedThrough && !',;]'.includes(unit)) {
            checkedThrough = fieldPathEnd(text, at, limit, isGap);
            const op = runEnd(text, checkedThrough, isGap, limit - checkedThrough);
            if (checkedThrough > at && op < limit && ':='.includes(text[op]!)) break;
        }
        if (!firstQuote && (unit === ',' || unit === ';' || unit === '[' || unit === ']')) {
            if (ordinary) break;
            if (unit === ']' && depth === 0) break;
            list = true;
            at++;
            if (unit === '[') maxDepth = Math.max(maxDepth, ++depth);
            if (unit === ']' && --depth === 0) {
                end = at;
                if (jsonArray) break;
            }
            continue;
        }
        const firstValue = at === start;
        if (jsonArray && quote !== '"') break;
        if (quote === undefined && initialQuote !== undefined && parts.length === 1 && !list) break;
        const from = quote !== undefined && !firstQuote ? at + 1 : at;
        let to: number;
        let next: number;
        if (quote !== undefined) {
            to = closingQuote(text, from, quote, 0, limit);
            if (to === -1) {
                if (!firstQuote) break;
                initialQuote = undefined; // No quoted item: tokenize the remaining content normally.
                continue;
            }
            next = runEnd(text, to, (c) => c === '\\', limit - to) + 1;
        } else {
            to = runEnd(text, from, (c) => !isMnemonicListGap(c) && !'{}'.includes(c) && (firstValue || !':='.includes(c)), limit - from);
            if (to === from) break;
            next = to;
        }
        const prefix = bip39Prefix(text, from, to);
        const terminal = quote === undefined && prefix.count > 0 && prefix.end < to
            && runEnd(text, prefix.end, (c) => '.!?)…'.includes(c), to - prefix.end) === to;
        if (terminal) next = to = prefix.end;
        if (prefix.count === 0 || prefix.end !== to) {
            if ((!firstQuote && (list || initialQuote !== undefined || (quote !== undefined && !ordinary)))
                || runEnd(text, from, isGap, to - from) === to) break;
            ordinary = true;
        }
        parts.push([from, to]);
        count += prefix.count;
        lastQuote = quote;
        end = at = next;
        if (terminal || (firstQuote && (ordinary || jsonKey))) break;
    }
    if (parts.length === 0 || (seed && count < SEED_PREFIX_WORDS)) return [];
    if (jsonArray) {
        // A flat JSON array of strings can be reduced to one string without dropping its quotes or brackets.
        if (depth === 0 && maxDepth === 1) return [[parts[0]![0], parts.at(-1)![1]]];
        return parts;
    }
    if (depth !== 0) return parts; // Do not remove an unmatched opening bracket.
    if (initialQuote === undefined) return [[start, end]];
    if (lastQuote === initialQuote && text[end - 1] === initialQuote) return [[start, parts.at(-1)![1]]];
    return parts;
}

export function prepareMnemonic(rule: MnemonicRule) {
    const label = compile(rule.label, 'g');
    const token = compile(rule.pattern, 'g');
    const newline = compile(rule.lineEnd, 'g');
    const isGap = charTest(rule.gapClass);
    const blocksBefore = charTest(rule.ignoreBeforeClass);

    return (text: string, selected: readonly Readonly<Range>[]): Range[] => {
        const ranges: Range[] = [];
        let lineEnd = -1;
        let queryEnd = -1;
        let nextSelected = 0;
        let match: RegExpExecArray | null;
        const enclosing = enclosingStrings(text, label);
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
            if (start !== valueStart && isValueStop(text[start] ?? '}')) continue;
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
            limit = Math.min(limit, enclosing.get(match.index)?.end ?? limit);
            const assignment = match[0].slice(match[1]!.length).trimStart();
            const jsonKey = match[1]!.startsWith('"') && assignment[0] === ':' && assignment[1] !== '='
                && (quote === '"' || (quote === undefined && text[valueStart] === '['));
            const found = keyedRanges(text, start, limit, quote, jsonKey, seed, isGap);
            if (found.length) {
                for (const range of found) ranges.push(range);
                label.lastIndex = found.at(-1)![1];
            }
        }
        if (text.length < MIN_PHRASE) return ranges;

        // A non-token, non-gap unit models a replacement without moving any offsets.
        if (selected.length || ranges.length) {
            const parts: string[] = [];
            let cursor = 0;
            for (const [start, end] of [...selected, ...ranges].sort((a, b) => a[0] - b[0])) {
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
