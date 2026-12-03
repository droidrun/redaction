import { applyHits, dedupeRanges, type Hit } from './hits.js';
import type { JsonScan } from './json-tokens.js';
import { buildPlaceholder, buildReadPlaceholder } from './placeholder.js';
import { ALGORITHMS_SPEC } from './spec.js';

/** Splice one set of hits, escaping placeholders where the source is serialized JSON. */
export function spliceText(text: string, hits: Hit[], scanJson: JsonScan, last4 = false): { text: string; hits: Hit[] } {
    if (!hits.length) return { text, hits };
    if (hits.some(({ ruleId }) => ruleId === ALGORITHMS_SPEC.ruleIds.sizeLimit)) {
        return { text: applyHits(text, hits, last4), hits };
    }
    const json = scanJson();
    if (!json) return { text: applyHits(text, hits, last4), hits };
    const { tokens, splitEscapes } = json;

    const parts: string[] = [];
    let nextToken = 0;
    let token = tokens[nextToken];
    let cursor = 0;
    for (const { ruleId, range: [start, end] } of dedupeRanges(hits)) {
        while (token && token.end <= start) token = tokens[++nextToken];
        const inString = token?.kind === 'string';
        if (!token || (inString
            ? start <= token.start || end >= token.end || splitEscapes.has(start) || splitEscapes.has(end)
            : start !== token.start || end !== token.end)) {
            const error = ALGORITHMS_SPEC.ruleIds.error;
            return { text: JSON.stringify(buildReadPlaceholder(error)), hits: [{ ruleId: error, range: [0, text.length] }] };
        }
        const marker = JSON.stringify(last4 ? buildPlaceholder(ruleId, text.slice(start, end)) : buildReadPlaceholder(ruleId));
        parts.push(text.slice(cursor, start), inString ? marker.slice(1, -1) : marker);
        cursor = end;
    }
    parts.push(text.slice(cursor));
    return { text: parts.join(''), hits };
}
