import { placeholderEndAt } from '../placeholder.js';
import { charTest, compile, foldLower, runEnd, type Range } from '../portable.js';
import { ALGORITHMS_SPEC, type Rule } from '../spec.js';
import { beginsWithBip39Words, bip39Word, validBip39Checksum } from './bip39.js';
import { closingQuote } from './closing-quote.js';

type MnemonicRule = Rule & { label: string; pattern: string; lineEnd: string; gapClass: string; ignoreBeforeClass: string };

const COUNTS = new Set(ALGORITHMS_SPEC.mnemonic.counts);
const MIN_WORD = Math.min(...ALGORITHMS_SPEC.mnemonic.words.map((word) => word.length));
const MIN_COUNT = Math.min(...COUNTS);
const MIN_PHRASE = MIN_COUNT * (MIN_WORD + 1) - 1;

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
        label.lastIndex = 0;
        while ((match = label.exec(text)) !== null) {
            if (match.index > 0 && blocksBefore(text[match.index - 1] as string)) continue;
            let start = label.lastIndex;
            if (lineEnd < start) {
                newline.lastIndex = start;
                lineEnd = newline.exec(text)?.index ?? text.length;
            }
            const seed = /^(?:seed|"seed"|'seed')$/.test(foldLower(match[1]!));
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
            if (seed && !beginsWithBip39Words(text, start)) continue;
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
            const close = quote === undefined ? -1 : closingQuote(text, start, quote, 0, limit);
            let end = close === -1 ? limit : close;
            if (close === -1) {
                for (let at = start; at < end; at += 1) {
                    if (',}];'.includes(text[at]!)) { end = at; break; }
                }
            }
            if (start < end && runEnd(text, start, isGap, end - start) < end) {
                ranges.push([start, end]);
                label.lastIndex = end;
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
