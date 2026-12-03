import { applyHits, dedupeRanges, type Hit } from './hits.js';
import { buildPlaceholder, buildReadPlaceholder } from './placeholder.js';
import type { Range } from './portable.js';
import { ALGORITHMS_SPEC } from './spec.js';

function isJson(text: string): boolean {
    try { JSON.parse(text); return true; } catch { return false; }
}

/** Only tokenize quotes after the runtime has validated the whole JSON source. */
function stringRanges(text: string, splitEscapes: Set<number>): Range[] {
    const ranges: Range[] = [];
    for (let open = text.indexOf('"'); open !== -1;) {
        let at = open + 1;
        while (text[at] !== '"') {
            if (text[at] !== '\\') { at++; continue; }
            const end = at + (text[at + 1] === 'u' ? 6 : 2);
            while (++at < end) splitEscapes.add(at);
        }
        ranges.push([open + 1, at]);
        open = text.indexOf('"', at + 1);
    }
    return ranges;
}

/** Scan and splice at the text boundary, after the caller has applied its input limits. */
export function redactWithJsonSafety(
    text: string, detect: (extension: boolean, strings?: readonly Range[]) => Hit[], last4 = false,
): { text: string; hits: Hit[] } {
    const splitEscapes = new Set<number>();
    const strings = /^[ \t\r\n]*["{[0-9tfn-]/.test(text) && isJson(text) ? stringRanges(text, splitEscapes) : undefined;
    const hits = detect(true, strings);
    if (!hits.length) return { text, hits };
    const output = applyHits(text, hits, last4);
    if (!strings || hits.some(({ ruleId }) => ruleId === ALGORITHMS_SPEC.ruleIds.sizeLimit) || isJson(output)) {
        return { text: output, hits };
    }

    const retry = dedupeRanges(detect(false, strings));
    // A hit covering the entire document can be represented as a JSON string without changing its range.
    if (retry.length === 1 && retry[0]!.range[0] === 0 && retry[0]!.range[1] === text.length) {
        return { text: JSON.stringify(applyHits(text, retry, last4)), hits: retry };
    }
    const parts: string[] = [];
    let nextString = 0;
    let cursor = 0;
    for (const { ruleId, range: [start, end] } of retry) {
        while (strings[nextString] && strings[nextString]![1] < start) nextString++;
        const span = strings[nextString];
        if (!span || start < span[0] || end > span[1] || splitEscapes.has(start) || splitEscapes.has(end)) {
            const error = ALGORITHMS_SPEC.ruleIds.error;
            return { text: JSON.stringify(buildReadPlaceholder(error)), hits: [{ ruleId: error, range: [0, text.length] }] };
        }
        const placeholder = last4 ? buildPlaceholder(ruleId, text.slice(start, end)) : buildReadPlaceholder(ruleId);
        parts.push(text.slice(cursor, start), JSON.stringify(placeholder).slice(1, -1));
        cursor = end;
    }
    parts.push(text.slice(cursor));
    return { text: parts.join(''), hits: retry };
}
