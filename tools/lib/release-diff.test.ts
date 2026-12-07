/**
 * release-diff.test.ts — alignment of an output with its input, the classification of a change between two
 * outputs, and the approvals that turn a change into an accepted one. Literal inputs and outputs only.
 */
import { expect, test } from 'bun:test';
import {
    alignText,
    alignValue,
    approvalScope,
    broadLeakApprovals,
    classify,
    columnOf,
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

function found(
    cls: RunFinding['finding']['cls'],
    mode: RunFinding['mode'],
    pii = false,
    id = 'case-1',
): RunFinding {
    return { id, tier: 'standard', mode, pii, finding: { cls, rules: [], detail: '' } };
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

test('a strict widening or relabelling, with or without pii, is reported and passes', () => {
    const runs = [found('widened', 'strict'), found('relabelled', 'strict', true)];
    expect(judge(runs, []).failing).toEqual([]);
});

test('a compat change with the pii option needs an approval as well', () => {
    const finding = classify(
        'contact person@example.com today',
        'contact [REDACTED:email] today',
        'contact [REDACTED:email] [REDACTED:other]',
    );
    expect(finding?.cls).toBe('widened');
    const run = found('widened', 'compat', true);
    expect(judge([run], []).failing).toEqual([run]);
    expect(judge([run], [approve('widened', 'compat', 'case-1')]).failing).toEqual([]);
});

test('a leak, a must-stay and an unaligned output fail in every mode, with or without pii', () => {
    for (const mode of ['compat', 'strict'] as const) {
        for (const pii of [false, true]) {
            const classes = ['leak', 'must-stay', 'unaligned'] as const;
            const runs = classes.map((cls) => found(cls, mode, pii));
            expect(judge(runs, []).failing).toHaveLength(3);
        }
    }
});

test('the report columns name the mode and the pii option', () => {
    expect(columnOf('compat', false)).toBe('compat');
    expect(columnOf('compat', true)).toBe('compat+pii');
    expect(columnOf('strict', true)).toBe('strict+pii');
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

test('approvals apply only against the release they were approved against', () => {
    expect(approvalScope('v0.4.1', 'v0.4.1')).toBe('apply');
    expect(approvalScope('v0.4.1', 'v0.4.2')).toBe('newer-baseline');
    expect(approvalScope('v0.4.1', 'v0.10.0')).toBe('newer-baseline');
    expect(approvalScope('v0.4.1', 'v0.4.0')).toBe('other');
    expect(approvalScope('v0.4.1', 'dd55c14')).toBe('other');
});

test('a placeholder suffix that repeats text it redacts is a leak', () => {
    const finding = classify(
        'password=abcDEF123ghiXYZ9',
        'password=[REDACTED:generic-keyword]',
        'password=[REDACTED:generic-keyword:XYZ9]',
    );
    expect(finding?.cls).toBe('leak');
    expect(finding?.rules).toEqual(['generic-keyword']);
});

test('a suffix that the last release carried too, or that is no part of the text, is not a leak', () => {
    const input = 'password=abcDEF123ghiXYZ9';
    const same = classify(
        input,
        'password=[REDACTED:generic-keyword:XYZ9]',
        'password=[REDACTED:generic-keyword:XYZ9]',
    );
    expect(same).toBeNull();
    const other = classify(
        input,
        'password=[REDACTED:generic-keyword]',
        'password=[REDACTED:generic-keyword:old]',
    );
    expect(other?.cls).toBe('relabelled');
});

test('a candidate that drops the suffix of the last release is relabelled', () => {
    const finding = classify(
        'password=abcDEF123ghiXYZ9',
        'password=[REDACTED:generic-keyword:XYZ9]',
        'password=[REDACTED:generic-keyword]',
    );
    expect(finding?.cls).toBe('relabelled');
});

test('syntax of a JSON document that the last release redacted is no leak', () => {
    const input = '["password="]';
    const finding = classify(input, '["password="[REDACTED:generic-keyword]', input);
    expect(finding).toBeNull();
});

test('a range of the last release over the closing quote and brace is no leak', () => {
    const input = '{"b":"password=\\"abc"}';
    const baseline = '{"b":"password=\\"[REDACTED:generic-keyword]';
    const candidate = '{"b":"password=\\"[REDACTED:generic-keyword]"}';
    expect(classify(input, baseline, candidate)).toBeNull();
});

test('value text that the last release redacted and the candidate shows is still a leak', () => {
    const input = '{"b":"password=\\"abc"}';
    const baseline = '{"b":"password=\\"[REDACTED:generic-keyword]';
    const candidate = '{"b":"password=\\"a[REDACTED:generic-keyword]"}';
    expect(classify(input, baseline, candidate)?.cls).toBe('leak');
});

test('an escape counts as leaked only when the escaped character is uncovered', () => {
    const input = '{"b":"x\\"y"}';
    const baseline = '{"b":"x[REDACTED:k]"}';
    const keepsChar = '{"b":"x\\[REDACTED:k]"}';
    const showsChar = '{"b":"x\\"[REDACTED:k]"}';
    expect(classify(input, baseline, keepsChar)).toBeNull();
    expect(classify(input, baseline, showsChar)?.cls).toBe('leak');
});

test('syntax is no leak in a text that is no JSON document', () => {
    const input = '["password=" tail]';
    const finding = classify(input, '["password="[REDACTED:generic-keyword]', input);
    expect(finding?.cls).toBe('leak');
});

test('the quotes around a placeholder for a number belong to the placeholder', () => {
    const input = '{"password":123456789}';
    const quoted = '{"password":"[REDACTED:generic-keyword]"}';
    expect(alignText(input, quoted, true)).toEqual([{ start: 12, end: 21, label: K }]);
    expect(alignText(input, quoted)).toBeNull();
    expect(classify(input, `{"password":${K}}`, quoted)).toBeNull();
    const relabelled = classify(input, '{"password":[REDACTED:old]}', quoted);
    expect(relabelled?.cls).toBe('relabelled');
});

test('the quotes around a placeholder for a container belong to the placeholder', () => {
    const input = '{"a":[1,2],"b":"keep"}';
    const quoted = '{"a":"[REDACTED:x]","b":"keep"}';
    expect(alignText(input, quoted, true)).toEqual([{ start: 5, end: 10, label: '[REDACTED:x]' }]);
    expect(classify(input, input, quoted)?.cls).toBe('widened');
});

test('quotes around a placeholder are not absorbed for text that is no token', () => {
    expect(alignText('{"a":"abc"}', '{"a":""[REDACTED:x]""}', true)).toBeNull();
    expect(alignText('password=123', 'password="[REDACTED:x]"', true)).toBeNull();
});

test('an approved leak passes and is reported apart from the other changes', () => {
    const run = found('leak', 'compat');
    expect(judge([run], []).failing).toEqual([run]);
    const judged = judge([run], [approve('leak', 'compat', 'case-1')]);
    expect(judged.failing).toEqual([]);
    expect(judged.approved).toEqual([run]);
});

test('every unit of an escape is value text on its own, the backslash is syntax', () => {
    const input = '"password=\\u0041"';
    const baseline = '"password=[REDACTED:k]"';
    const digitsShown = '"password=[REDACTED:k]0041"';
    const finding = classify(input, baseline, digitsShown);
    expect(finding?.cls).toBe('leak');
    expect(classify(input, digitsShown, baseline)?.cls).toBe('widened');
    const keepsBackslash = classify(input, baseline, '"password=\\[REDACTED:k]"');
    expect(keepsBackslash).toBeNull();
});

test('a leak approval with a star may stand for one vector case only', () => {
    const entry = approve('leak', 'compat', 'matrix:keywords:feedback:*');
    const ids = [
        'matrix:keywords:feedback: token=Basic hunter2:plain:compat',
        'matrix:keywords:feedback: token=Basic hunter2:yaml:compat',
        'matrix:keywords:feedback: sessionid: hunter2:plain:compat',
    ];
    const problems = broadLeakApprovals([entry], ids);
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('matrix:keywords:feedback: token=Basic hunter2');
    expect(problems[0]).toContain('matrix:keywords:feedback: sessionid: hunter2');
    const narrow = approve('leak', 'compat', 'matrix:keywords:feedback: token=Basic hunter2:*');
    expect(broadLeakApprovals([narrow], ids)).toEqual([]);
    expect(broadLeakApprovals([approve('widened', 'compat', 'matrix:*')], ids)).toEqual([]);
    expect(broadLeakApprovals([approve('leak', 'compat', ids[0] as string)], ids)).toEqual([]);
});

test('an output that moves the keys of an object is unaligned', () => {
    const input = { a: 1, b: 2 };
    expect(classify(input, { a: 1, b: 2 }, { b: 2, a: 1 })?.cls).toBe('unaligned');
    expect(classify(input, { b: 2, a: 1 }, { a: 1, b: 2 })?.cls).toBe('unaligned');
});

test('a replaced key keeps its place among the keys', () => {
    const input = { first: 1, 'password=x': 2, last: 3 };
    const inPlace = { first: 1, '[REDACTED:k]': 2, last: 3 };
    const moved = { first: 1, last: 3, '[REDACTED:k]': 2 };
    expect(classify(input, inPlace, inPlace)).toBeNull();
    expect(classify(input, inPlace, moved)?.cls).toBe('unaligned');
});

test('a baseline range that ran out of its string over the next member is no leak beyond the string', () => {
    const input = '{"a":"password=\\"abc","b":1}';
    const baseline = '{"a":"password=\\"[REDACTED:generic-keyword]';
    const clamped = '{"a":"password=\\"[REDACTED:generic-keyword]","b":1}';
    expect(classify(input, baseline, clamped)).toBeNull();
});

test('the units of the starting string still count', () => {
    const input = '{"a":"password=\\"abc","b":1}';
    const baseline = '{"a":"password=\\"[REDACTED:generic-keyword]';
    const showsValue = '{"a":"password=\\"abc[REDACTED:generic-keyword]';
    expect(classify(input, baseline, showsValue)?.cls).toBe('leak');
});

test('a baseline range that ran out of a number is cut at the number', () => {
    const input = '{"a":1,"b":"x"}';
    const baseline = '{"a":[REDACTED:k]';
    expect(classify(input, baseline, '{"a":[REDACTED:k],"b":"x"}')).toBeNull();
    expect(classify(input, baseline, input)?.cls).toBe('leak');
});

test('a baseline range that starts between the values is not cut', () => {
    const input = '{"a":1,"b":"x"}';
    const baseline = '{"a":1[REDACTED:k]';
    expect(classify(input, baseline, input)?.cls).toBe('leak');
});
