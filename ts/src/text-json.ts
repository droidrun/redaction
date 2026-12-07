import { applyHits, dedupeRanges, type Hit } from './hits.js';
import { firstTokenFrom, type JsonScan, type JsonTokens } from './json-tokens.js';
import { buildPlaceholder, buildReadPlaceholder } from './placeholder.js';
import { ALGORITHMS_SPEC } from './spec.js';

/** What a hit becomes in whole valid JSON: string content, a whole scalar token, or a whole container. */
type Widened = { ruleId: string; start: number; end: number; kind: 'content' | 'scalar' | 'container' };

/** What `spliceText` needs besides the merged hits. */
export type SpliceOpts = {
    last4?: boolean;
    /** The hits before the merge: a whole JSON text widens each on its own (default: the merged hits). */
    raw?: readonly Hit[];
    /** The hits of the rules over one string's content on its own (offsets within the content). */
    rescan?: (content: string) => Hit[];
};

/** Splice one set of hits, escaping placeholders where the source is serialized JSON. */
export function spliceText(
    text: string,
    hits: Hit[],
    scanJson: JsonScan,
    { last4 = false, raw = hits, rescan }: SpliceOpts = {},
): { text: string; hits: Hit[] } {
    if (!hits.length) return { text, hits };
    if (hits.some(({ ruleId }) => ruleId === ALGORITHMS_SPEC.ruleIds.sizeLimit)) {
        return { text: applyHits(text, hits, last4), hits };
    }
    const json = scanJson();
    if (!json) return { text: applyHits(text, hits, last4), hits };
    const again = rescan ? rescanSwallowed(text, byStart(raw), json, rescan) : [];
    const reported = again.length ? dedupeRanges([...hits, ...again]) : hits;
    const widened = widenHits(text, byStart([...raw, ...again]), json);
    if (!widened) {
        const error = ALGORITHMS_SPEC.ruleIds.error;
        const hit: Hit = { ruleId: error, range: [0, text.length] };
        return { text: JSON.stringify(buildReadPlaceholder(error)), hits: [hit] };
    }
    const quoteValues = /^[ \t\r\n]*[{[]/.test(text);
    const parts: string[] = [];
    let cursor = 0;
    for (const { ruleId, start, end, kind } of widened) {
        const placeholder = last4 && kind !== 'container'
            ? buildPlaceholder(ruleId, text.slice(start, end))
            : buildReadPlaceholder(ruleId);
        const marker = JSON.stringify(placeholder);
        parts.push(text.slice(cursor, start));
        if (kind === 'content') parts.push(marker.slice(1, -1));
        else parts.push(quoteValues ? marker : placeholder);
        cursor = end;
    }
    parts.push(text.slice(cursor));
    return { text: parts.join(''), hits: reported };
}

/** A hit that starts inside a string and runs past its closing quote stays inside that string, and the
 *  strings it runs over would lose the hits the rules did not make there. Each string whose opening quote
 *  lies in the part past the closing quote is scanned on its own (SPEC 9.1). */
function rescanSwallowed(
    text: string,
    hits: readonly Hit[],
    json: JsonTokens,
    rescan: (content: string) => Hit[],
): Hit[] {
    const found: Hit[] = [];
    const done = new Set<number>();
    let at = 0;
    for (const { range: [start, end] } of hits) {
        while (at < json.tokens.length && json.tokens[at]!.end <= start) at++;
        const token = json.tokens[at];
        if (token === undefined || token.start > start || token.kind !== 'string') continue;
        for (let next = at + 1; next < json.tokens.length && json.tokens[next]!.start < end; next++) {
            const swallowed = json.tokens[next]!;
            if (swallowed.kind !== 'string' || done.has(next)) continue;
            done.add(next);
            const content = text.slice(swallowed.start + 1, swallowed.end - 1);
            const offset = swallowed.start + 1;
            for (const { ruleId, range } of rescan(content)) {
                found.push({ ruleId, range: [range[0] + offset, range[1] + offset] });
            }
        }
    }
    return found;
}

function byStart(hits: readonly Hit[]): Hit[] {
    return [...hits].sort((a, b) => a.range[0] - b.range[0]);
}

/** Grow each hit to the JSON syntax unit it touches, or null if one hit spans two values (SPEC 9.1).
 *  A hit that holds no value text is dropped. */
function widenHits(text: string, hits: readonly Hit[], json: JsonTokens): Widened[] | null {
    const widened: Widened[] = [];
    let at = 0;
    for (const { ruleId, range: [start, end] } of hits) {
        while (at < json.tokens.length && json.tokens[at]!.end <= start) at++;
        const next = widenHit(text, ruleId, start, end, json, at);
        if (!next) return null;
        if (next.start === next.end) continue;
        const last = widened[widened.length - 1];
        if (last && next.start <= last.end) last.end = Math.max(last.end, next.end);
        else widened.push(next);
    }
    return widened;
}

/** `at` is the first token that ends after `start`. An empty result holds no value text. */
function widenHit(
    text: string,
    ruleId: string,
    start: number,
    end: number,
    json: JsonTokens,
    at: number,
): Widened | null {
    const token = json.tokens[at];
    if (token === undefined || token.start > start) return widenSyntax(text, ruleId, start, end, json);
    if (token.kind !== 'string') {
        if (reachesNextToken(json, token.end, end)) return null;
        return { ruleId, start: token.start, end: token.end, kind: 'scalar' };
    }
    const from = escapeStart(json, Math.max(start, token.start + 1));
    const to = escapeEnd(text, json, Math.min(end, token.end - 1));
    return { ruleId, start: from, end: Math.max(from, to), kind: 'content' };
}

/** A hit that starts between tokens replaces the whole value when it starts at a `{` or `[`.
 *  Otherwise it may only hold syntax without a bracket that opens a value. */
function widenSyntax(
    text: string,
    ruleId: string,
    start: number,
    end: number,
    json: JsonTokens,
): Widened | null {
    const close = json.containers.get(start);
    if (close !== undefined) {
        if (reachesNextToken(json, close, end)) return null;
        return { ruleId, start, end: close, kind: 'container' };
    }
    if (reachesNextToken(json, start, end) || /[{[]/.test(text.slice(start, end))) return null;
    return { ruleId, start, end: start, kind: 'content' };
}

/** True when a hit that ends at `end` reaches into the first token at or after `valueEnd`. */
function reachesNextToken(json: JsonTokens, valueEnd: number, end: number): boolean {
    const next = json.tokens[firstTokenFrom(json.tokens, valueEnd)];
    return next !== undefined && next.start < end;
}

function escapeStart(json: JsonTokens, at: number): number {
    return json.splitEscapes.get(at) ?? at;
}

function escapeEnd(text: string, json: JsonTokens, at: number): number {
    const start = json.splitEscapes.get(at);
    if (start === undefined) return at;
    return start + (text[start + 1] === 'u' ? 6 : 2);
}
