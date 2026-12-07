/**
 * json-property.test.ts — the generator writes at least 2,000 valid JSON documents with a shape id each,
 * from a seed; the check fails an output that is not valid JSON, one that holds the error placeholder, and
 * one that shows a planted secret.
 */
import { expect, test } from 'bun:test';
import { runCheck } from './checks.ts';
import { DEFAULT_SEED, propertyCases, SHAPE_IDS } from './json-property.ts';
import { loadVectors } from './vectors.ts';

const vectors = loadVectors();
const cases = propertyCases(DEFAULT_SEED, vectors);

function depth(value: unknown): number {
    if (typeof value !== 'object' || value === null) return 0;
    const children = Object.values(value as object).map(depth);
    return 1 + Math.max(0, ...children);
}

test('at least 2,000 documents, every one valid JSON as text', () => {
    expect(cases.length).toBeGreaterThanOrEqual(2000);
    for (const item of cases) expect(() => JSON.parse(item.input as string)).not.toThrow();
});

test('every case id is unique and names its shape', () => {
    expect(new Set(cases.map((item) => item.id)).size).toBe(cases.length);
    const shapes = new Set(cases.map((item) => item.id.split(':')[1]));
    const required = ['numeric-secret', 'container-value', 'long-number', 'escape-adjacent', 'plain-string'];
    for (const shape of required) expect(shapes.has(shape)).toBe(true);
    expect([...shapes].sort()).toEqual([...SHAPE_IDS].sort());
});

test('documents are at most four levels deep and a long number has 18 digits or more', () => {
    const generated = cases.filter((item) => !item.id.includes('vector-string'));
    const depths = generated.map((item) => depth(JSON.parse(item.input as string)));
    expect(Math.max(...depths)).toBeLessThanOrEqual(4);
    const long = cases.find((item) => item.id.startsWith('json-property:long-number:'));
    expect(long?.checks?.standard).toMatchObject({ kind: 'json' });
    const secrets = (long?.checks?.standard as { secrets: string[] }).secrets;
    expect(secrets[0]?.length).toBeGreaterThanOrEqual(18);
});

test('the same seed gives the same documents, another seed other ones', () => {
    const inputs = (list: typeof cases): unknown[] => list.map((item) => item.input);
    expect(inputs(propertyCases(DEFAULT_SEED, vectors))).toEqual(inputs(cases));
    expect(inputs(propertyCases(7, vectors))).not.toEqual(inputs(cases));
});

const json = { kind: 'json' as const, secrets: ['hunter2xyz'] };

test('an output that is not valid JSON fails', () => {
    const failed = runCheck(json, '{"password":123456789}', '{"password":[REDACTED:generic-keyword]}');
    expect(failed).toEqual({ kind: 'invalid-json', reason: 'the output is not valid JSON' });
});

test('the error placeholder fails and no gap can cover it', () => {
    const failed = runCheck(json, '{"password":123456789}', '"[REDACTED:error]"');
    expect(failed).toEqual({ kind: 'error-placeholder', reason: 'the output has [REDACTED:error]' });
});

test('a planted secret that is still there fails', () => {
    const failed = runCheck(json, '{"note":"hunter2xyz"}', '{"note":"hunter2xyz"}');
    expect(failed).toEqual({ kind: 'secret-visible', reason: 'visible: hunter2xyz' });
});

test('a valid redacted document passes', () => {
    const output = '{"password":"[REDACTED:generic-keyword]"}';
    expect(runCheck(json, '{"password":"hunter2xyz"}', output)).toBeNull();
});

test('the other checks: a must-stay input and secrets in the leaves of a JSON value', () => {
    expect(runCheck({ kind: 'stay' }, 'a b', 'a b')).toBeNull();
    expect(runCheck({ kind: 'stay' }, 'a b', 'a [REDACTED:x]')?.kind).toBe('changed-must-stay');
    const absent = { kind: 'absent' as const, secrets: ['hunter2xyz'] };
    expect(runCheck(absent, {}, { data: { v: 'a hunter2xyz' } })?.reason).toBe('visible: hunter2xyz');
    expect(runCheck(absent, {}, { data: { v: 'a [REDACTED:x]' } })).toBeNull();
});
