/**
 * release-diff.test.ts — alignment of an output with its input, the classification of a change between two
 * outputs, and the approvals that turn a change into an accepted one. Literal inputs and outputs only.
 */
import { expect, test } from 'bun:test';
import {
    alignText,
    alignValue,
    classify,
    judge,
    matchesCase,
    stayFinding,
    type Approval,
    type RunFinding,
} from './release-diff.ts';

const K = '[REDACTED:generic-keyword]';

test('an unchanged output has no ranges', () => {
    expect(alignText('plain text', 'plain text')).toEqual([]);
});

test('one placeholder gives the range it replaced', () => {
    expect(alignText('password=hunter2 end', `password=${K} end`)).toEqual([
        { start: 9, end: 16, label: K },
    ]);
});

test('several placeholders give one range each, in order', () => {
    const spans = alignText('a=xx1 b=yy22 c', `a=${K} b=[REDACTED:other] c`);
    expect(spans).toEqual([
        { start: 2, end: 5, label: K },
        { start: 8, end: 12, label: '[REDACTED:other]' },
    ]);
});

test('a numbered placeholder aligns like any other', () => {
    expect(alignText('x npm_abc1234567 y', 'x [REDACTED:npm#2] y')).toEqual([
        { start: 2, end: 16, label: '[REDACTED:npm#2]' },
    ]);
});

test('adjacent placeholders align, each with a non-empty range', () => {
    expect(alignText('abcdef', '[REDACTED:a][REDACTED:b]')).toEqual([
        { start: 0, end: 1, label: '[REDACTED:a]' },
        { start: 1, end: 6, label: '[REDACTED:b]' },
    ]);
});

test('an output whose literals do not fit the input does not align', () => {
    expect(alignText('a b', 'a c')).toBeNull();
    expect(alignText('key=abc', `other=${K}`)).toBeNull();
    expect(alignText('key=', `key=${K}`)).toBeNull();
});

test('a placeholder that the input already held is not a redaction', () => {
    const input = '[REDACTED:old] pw=abcdefgh';
    const spans = alignText(input, `[REDACTED:old] pw=${K}`);
    expect(spans).toEqual([{ start: 18, end: 26, label: K }]);
});

test('a JSON value aligns leaf by leaf, keys and numbers included', () => {
    const input = { password: 123456, note: 'ok abcdefgh' };
    const output = { password: '[REDACTED:key-context]', note: `ok ${K}` };
    const coverage = alignValue(input, output);
    expect([...(coverage ?? new Map()).keys()].sort()).toEqual(['["k:note"]', '["k:password"]']);
});

test('a replaced container redacts every leaf under it', () => {
    const coverage = alignValue({ auth: { value: 'abcdef' } }, { auth: '[REDACTED:key-context]' });
    expect([...(coverage ?? new Map()).keys()].sort()).toEqual([
        '["k:auth","k:value"]',
        '["k:auth","key:value"]',
    ]);
});

test('a leak: the last release hid it, the candidate shows it', () => {
    const finding = classify('token=abcd1234 x', `token=${K} x`, 'token=abcd1234 x');
    expect(finding?.cls).toBe('leak');
    expect(finding?.rules).toEqual(['generic-keyword']);
});

test('a leak in a JSON number', () => {
    const baseline = { password: '[REDACTED:key-context]' };
    expect(classify({ password: 123456 }, baseline, { password: 123456 })?.cls).toBe('leak');
});

test('a partly narrower range is a leak', () => {
    const finding = classify('pw=abcdefgh', 'pw=[REDACTED:a]', 'pw=abcd[REDACTED:a]');
    expect(finding?.cls).toBe('leak');
});

test('more redacted units are widened', () => {
    const input = 'key=abcdefgh next=zzzzzzzz';
    const finding = classify(input, `key=${K} next=zzzzzzzz`, `key=${K} next=${K}`);
    expect(finding?.cls).toBe('widened');
    expect(finding?.rules).toEqual(['generic-keyword']);
});

test('the same ranges under another placeholder are relabelled', () => {
    const finding = classify('key=abcdefgh z', 'key=[REDACTED:old] z', 'key=[REDACTED:new] z');
    expect(finding?.cls).toBe('relabelled');
    expect(finding?.rules).toEqual(['new']);
});

test('a numbered placeholder instead of a plain one is relabelled, not a leak', () => {
    const finding = classify('x npm_abc1234567 y', 'x [REDACTED:npm] y', 'x [REDACTED:npm#2] y');
    expect(finding?.cls).toBe('relabelled');
});

test('a change outside the placeholders is unaligned', () => {
    expect(classify('a b', 'a b', 'a c')?.cls).toBe('unaligned');
});

test('equal outputs are no finding', () => {
    expect(classify('key=abcdefgh', `key=${K}`, `key=${K}`)).toBeNull();
});

test('a must-stay input that the candidate changes names the rule', () => {
    const finding = stayFinding('Error: Code: E1234', 'Error: [REDACTED:otp]');
    expect(finding?.cls).toBe('must-stay');
    expect(finding?.rules).toEqual(['otp']);
    expect(stayFinding('Error: Code: E1234', 'Error: Code: E1234')).toBeNull();
});

function found(cls: RunFinding['finding']['cls'], mode: RunFinding['mode'], id = 'case-1'): RunFinding {
    return { id, tier: 'standard', mode, finding: { cls, rules: [], detail: '' } };
}

const approve = (cls: Approval['class'], mode: Approval['mode'], pattern: string): Approval => ({
    class: cls,
    mode,
    case: pattern,
    reason: 'because',
});

test('a compat change without approval fails, with approval it passes', () => {
    const run = found('widened', 'compat');
    expect(judge([run], []).failing).toEqual([run]);
    const judged = judge([run], [approve('widened', 'compat', 'case-*')]);
    expect(judged.failing).toEqual([]);
    expect(judged.approved).toEqual([run]);
});

test('an approval matches class and mode, not the other classes', () => {
    const run = found('relabelled', 'compat');
    expect(judge([run], [approve('widened', 'compat', 'case-1')]).failing).toEqual([run]);
    expect(judge([run], [approve('relabelled', 'strict', 'case-1')]).failing).toEqual([run]);
});

test('a strict or pii widening is reported and passes', () => {
    expect(judge([found('widened', 'strict'), found('relabelled', 'pii')], []).failing).toEqual([]);
});

test('a leak, a must-stay and an unaligned output fail in every mode', () => {
    for (const mode of ['compat', 'strict', 'pii'] as const) {
        const runs = [found('leak', mode), found('must-stay', mode), found('unaligned', mode)];
        expect(judge(runs, []).failing).toHaveLength(3);
    }
});

test('an approval that matches nothing is stale', () => {
    const entry = approve('widened', 'compat', 'gone-*');
    expect(judge([found('widened', 'compat')], [entry]).stale).toEqual([entry]);
});

test('a case pattern is literal except for `*`', () => {
    expect(matchesCase('matrix:a:*', 'matrix:a:b:c')).toBe(true);
    expect(matchesCase('matrix:*:plain:*', 'matrix:f:n:plain:compat')).toBe(true);
    expect(matchesCase('a.b', 'axb')).toBe(false);
    expect(matchesCase('exact', 'exact2')).toBe(false);
});
