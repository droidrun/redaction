/**
 * contexts.test.ts — the 12 wrappers write the literal text the matrix promises, and a vector becomes matrix
 * cases with the id, the mode and the checks of SPEC section 14's expectations.
 */
import { expect, test } from 'bun:test';
import { matrixCases, secretSegments, WRAPPERS } from './contexts.ts';
import type { VectorEntry } from './vectors.ts';

const IDS = [
    'plain',
    'single-quoted',
    'double-quoted',
    'json-string',
    'json-escaped',
    'array-item',
    'object-value',
    'assign',
    'colon',
    'yaml',
    'crlf',
    'markdown',
];

test('exactly the twelve wrapper ids', () => {
    expect(WRAPPERS.map((wrapper) => wrapper.id)).toEqual(IDS);
});

test('each wrapper writes its literal form of x"y', () => {
    const wrapped = Object.fromEntries(WRAPPERS.map((wrapper) => [wrapper.id, wrapper.wrap('x"y')]));
    expect(wrapped).toEqual({
        plain: 'x"y',
        'single-quoted': `'x"y'`,
        'double-quoted': '"x\\"y"',
        'json-string': '{"note":"x\\"y"}',
        'json-escaped': '{"payload":"{\\"note\\":\\"x\\\\\\"y\\"}"}',
        'array-item': '["x","x\\"y","y"]',
        'object-value': { data: { v: 'x"y' } },
        assign: 'note=x"y',
        colon: 'note: x"y',
        yaml: 'items:\n  - x"y\n',
        crlf: 'line one\r\nx"y\r\nline three',
        markdown: '```\nx"y\n```',
    });
});

test('a secret segment is written the way its wrapper escapes it', () => {
    const escaped = Object.fromEntries(WRAPPERS.map((wrapper) => [wrapper.id, wrapper.escape('a"b\\c')]));
    expect(escaped['double-quoted']).toBe('a\\"b\\\\c');
    expect(escaped['json-string']).toBe('a\\"b\\\\c');
    expect(escaped['json-escaped']).toBe('a\\\\\\"b\\\\\\\\c');
    expect(escaped['single-quoted']).toBe('a"b\\\\c');
    expect(escaped.plain).toBe('a"b\\c');
});

const REDACTED_TAIL = 'password=[REDACTED:generic-keyword] tail';

const vector = (over: Partial<VectorEntry>): VectorEntry => ({
    file: 'keywords',
    index: 0,
    name: 'pw',
    input: 'password=hunter2xyz tail',
    mode: 'compat',
    opts: {},
    expected: { standard: REDACTED_TAIL, full: REDACTED_TAIL },
    mustStay: false,
    plain: true,
    ...over,
});

test('the secret segments are the redacted ranges of at least four units', () => {
    expect(secretSegments('password=hunter2xyz tail', 'password=[REDACTED:k] tail')).toEqual(['hunter2xyz']);
    expect(secretSegments('pw=abc tail', 'pw=[REDACTED:k] tail')).toEqual([]);
    expect(secretSegments('a b', 'a c')).toBeNull();
});

test('a must-hit vector becomes one case per wrapper with the secret to hide', () => {
    const cases = matrixCases([vector({})]);
    expect(cases.map((item) => item.id)).toEqual(IDS.map((id) => `matrix:keywords:pw:${id}:compat`));
    const jsonString = cases.find((item) => item.wrapper === 'json-string');
    expect(jsonString?.checks.standard).toEqual({ kind: 'absent', secrets: ['hunter2xyz'] });
    expect(jsonString?.input).toBe('{"note":"password=hunter2xyz tail"}');
});

test('a vector that must stay becomes a case that must stay', () => {
    const text = 'the secretary called';
    const stays = vector({
        file: 'false-positives',
        input: text,
        expected: { standard: text, full: text },
        mustStay: true,
    });
    const cases = matrixCases([stays]);
    expect(cases).toHaveLength(12);
    expect(cases[0]?.checks.full).toEqual({ kind: 'stay' });
    expect(cases[0]?.mustStay).toBe(true);
});

test('a vector with a limit, a JSON input or no checkable secret is not wrapped', () => {
    expect(matrixCases([vector({ opts: { maxChars: 10 } })])).toEqual([]);
    expect(matrixCases([vector({ input: { a: 1 } })])).toEqual([]);
    const redacted = 'pw=[REDACTED:k]';
    const short = vector({ input: 'pw=abc', expected: { standard: redacted, full: redacted } });
    expect(matrixCases([short])).toEqual([]);
});

test('the mode and the pii option of the vector are the case mode and option', () => {
    const [first] = matrixCases([vector({ mode: 'strict', opts: { pii: true } })]);
    expect(first?.id).toBe('matrix:keywords:pw:plain:strict');
    expect(first?.opts).toEqual({ pii: true });
});

test('a vector that is a JSON object or array runs in the plain wrapper only', () => {
    const redacted = '{"password":"[REDACTED:k]"}';
    const object = vector({
        input: '{"password":"hunter2xyz"}',
        expected: { standard: redacted, full: redacted },
    });
    expect(matrixCases([object]).map((item) => item.wrapper)).toEqual(['plain']);
    const kept = '["password=[REDACTED:k]"]';
    const list = vector({ input: '["password=hunter2xyz"]', expected: { standard: kept, full: kept } });
    expect(matrixCases([list]).map((item) => item.wrapper)).toEqual(['plain']);
});

test('a vector that is a JSON string or number is wrapped like any text', () => {
    const redacted = '"password=[REDACTED:k]"';
    const text = vector({ input: '"password=hunter2xyz"', expected: { standard: redacted, full: redacted } });
    expect(matrixCases([text])).toHaveLength(12);
});
