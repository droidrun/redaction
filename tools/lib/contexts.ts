/**
 * The context matrix: every text vector inside 12 wrappers (a log line, a quoted string, a JSON document, an
 * array item, a YAML list, CRLF lines, a code fence ...). A must-hit vector must still hide its secret
 * there; a must-stay vector must still come back unchanged. Each wrapped case has the stable id
 * `matrix:FILE:CASE:WRAPPER:MODE` and goes through the differential test as well.
 */
import type { Tier } from '../diff/protocol.ts';
import type { Check } from './checks.ts';
import { isJsonContainer } from './json-syntax.ts';
import { alignText } from './release-diff.ts';
import type { VectorEntry } from './vectors.ts';

/** A secret segment shorter than this many units is not checked: it would match ordinary text. */
export const MIN_SECRET_UNITS = 4;
/** A vector longer than this is not wrapped. */
const MAX_WRAPPED_UNITS = 20_000;
const TIERS: Tier[] = ['standard', 'full'];

export type Wrapper = {
    id: string;
    kind: 'text' | 'json';
    wrap(input: string): unknown;
    /** A secret segment the way the wrapper writes it. */
    escape(segment: string): string;
};

export function jsonEscape(text: string): string {
    return JSON.stringify(text).slice(1, -1);
}

function quoted(quote: string): (text: string) => string {
    return (text) => text.replace(new RegExp(`[\\\\${quote}]`, 'g'), '\\$&');
}

const same = (text: string): string => text;
const PLAIN_WRAPPER = 'plain';

function textWrapper(id: string, wrap: (input: string) => string, escape = same): Wrapper {
    return { id, kind: 'text', wrap, escape };
}

function jsonStringForm(input: string): string {
    return `{"note":"${jsonEscape(input)}"}`;
}

export const WRAPPERS: Wrapper[] = [
    textWrapper(PLAIN_WRAPPER, same),
    textWrapper('single-quoted', (input) => `'${quoted("'")(input)}'`, quoted("'")),
    textWrapper('double-quoted', (input) => `"${quoted('"')(input)}"`, quoted('"')),
    textWrapper('json-string', jsonStringForm, jsonEscape),
    textWrapper(
        'json-escaped',
        (input) => JSON.stringify({ payload: jsonStringForm(input) }),
        (segment) => jsonEscape(jsonEscape(segment)),
    ),
    textWrapper('array-item', (input) => `["x","${jsonEscape(input)}","y"]`, jsonEscape),
    { id: 'object-value', kind: 'json', wrap: (input) => ({ data: { v: input } }), escape: same },
    textWrapper('assign', (input) => `note=${input}`),
    textWrapper('colon', (input) => `note: ${input}`),
    textWrapper('yaml', (input) => `items:\n  - ${input}\n`),
    textWrapper('crlf', (input) => `line one\r\n${input}\r\nline three`),
    textWrapper('markdown', (input) => `\`\`\`\n${input}\n\`\`\``),
];

export type MatrixCase = {
    id: string;
    file: string;
    name: string;
    wrapper: string;
    mode: 'compat' | 'strict';
    kind: 'text' | 'json';
    input: unknown;
    opts: { pii?: boolean };
    mustStay: boolean;
    checks: Partial<Record<Tier, Check>>;
};

/** The input segments of the redacted ranges of `expected` (at least MIN_SECRET_UNITS long), or null when the
 *  expected output does not align with the input. */
export function secretSegments(input: string, expected: string): string[] | null {
    const spans = alignText(input, expected);
    if (spans === null) return null;
    return spans
        .map((span) => input.slice(span.start, span.end))
        .filter((segment) => segment.length >= MIN_SECRET_UNITS);
}

function checkFor(vector: VectorEntry, wrapper: Wrapper, tier: Tier): Check | undefined {
    const input = vector.input as string;
    const expected = vector.expected[tier];
    if (expected === input) return { kind: 'stay' };
    if (typeof expected !== 'string') return undefined;
    const segments = secretSegments(input, expected);
    if (segments === null || segments.length === 0) return undefined;
    return { kind: 'absent', secrets: segments.map((segment) => wrapper.escape(segment)) };
}

/** Wrapping is for a text vector with at most a `pii` option (a limit would count the wrapper too). */
export function isWrappable(vector: VectorEntry): boolean {
    const onlyPii = Object.keys(vector.opts).every((key) => key === 'pii');
    const text = typeof vector.input === 'string';
    return text && onlyPii && (vector.input as string).length <= MAX_WRAPPED_UNITS;
}

/** The wrappers a vector runs in: all of them, but `plain` only for a text that is a JSON object or array.
 *  Wrapped, that text is text, and the JSON contract it tests (a valid document stays valid) does not apply;
 *  the JSON property covers the JSON shapes. */
function wrappersOf(vector: VectorEntry): Wrapper[] {
    if (!isJsonContainer(vector.input as string)) return WRAPPERS;
    return WRAPPERS.filter((wrapper) => wrapper.id === PLAIN_WRAPPER);
}

export function matrixCases(vectors: VectorEntry[]): MatrixCase[] {
    const cases: MatrixCase[] = [];
    for (const vector of vectors.filter(isWrappable)) {
        for (const wrapper of wrappersOf(vector)) {
            const checks: Partial<Record<Tier, Check>> = {};
            for (const tier of TIERS) {
                const check = checkFor(vector, wrapper, tier);
                if (check !== undefined) checks[tier] = check;
            }
            if (Object.keys(checks).length === 0) continue;
            const id = `matrix:${vector.file}:${vector.name}:${wrapper.id}:${vector.mode}`;
            cases.push({
                id,
                file: vector.file,
                name: vector.name,
                wrapper: wrapper.id,
                mode: vector.mode,
                kind: wrapper.kind,
                input: wrapper.wrap(vector.input as string),
                opts: vector.opts.pii === undefined ? {} : { pii: vector.opts.pii },
                mustStay: vector.mustStay,
                checks,
            });
        }
    }
    return cases;
}
