/**
 * gaps.test.ts — the both-ways check of spec/gaps.json: a failure that no entry covers, an entry that no
 * failure matches, the fail-closed placeholder that no entry can cover, and the tie of each entry to SPEC
 * section 15.
 */
import { expect, test } from 'bun:test';
import { gapProblems, gapTitles, judgeGaps, type Failure, type Gap } from './gaps.ts';

const gap = (id: string, match: string, check: Gap['check'] = 'matrix'): Gap => ({
    id,
    check,
    match,
    section15: 'Bearer credentials',
    note: 'n',
});

const failure = (id: string, gappable = true): Failure => ({
    id,
    check: id.startsWith('matrix:') ? 'matrix' : 'json-property',
    tier: 'standard',
    mode: 'compat',
    reason: 'visible',
    gappable,
});

test('a failure that an entry matches is a known gap', () => {
    const entry = gap('a', 'matrix:keywords:*');
    const judged = judgeGaps([failure('matrix:keywords:one:plain:compat')], [entry]);
    expect(judged.unknown).toEqual([]);
    expect(judged.closed).toEqual([]);
    expect(judged.known.get(entry)).toHaveLength(1);
});

test('a failure that no entry matches is unknown', () => {
    const judged = judgeGaps([failure('matrix:pii:one:plain:compat')], [gap('a', 'matrix:keywords:*')]);
    expect(judged.unknown).toHaveLength(1);
});

test('an entry that no failure matches is closed: delete it', () => {
    const entry = gap('a', 'matrix:keywords:*');
    expect(judgeGaps([], [entry]).closed).toEqual([entry]);
});

test('an entry covers the failures of its own check only', () => {
    const entry = gap('a', 'json-property:*', 'matrix');
    const judged = judgeGaps([failure('json-property:numeric-secret:pin:1')], [entry]);
    expect(judged.unknown).toHaveLength(1);
    expect(judged.closed).toEqual([entry]);
});

test('the fail-closed placeholder is never a known gap', () => {
    const entry = gap('a', 'json-property:numeric-secret:*', 'json-property');
    const judged = judgeGaps([failure('json-property:numeric-secret:pin:1', false)], [entry]);
    expect(judged.unknown).toHaveLength(1);
    expect(judged.closed).toEqual([entry]);
});

test('one failure belongs to every entry that matches it', () => {
    const entries = [
        gap('a', 'json-property:*:pin:*', 'json-property'),
        gap('b', 'json-property:numeric-secret:*', 'json-property'),
    ];
    const judged = judgeGaps([failure('json-property:numeric-secret:pin:1')], entries);
    expect(judged.closed).toEqual([]);
});

const SPEC_TEXT = `## 15. Known portability risks

- **Numbers**: the double model.

### Known detection gaps

intro

- **Bearer credentials** may stop at an escaped quote.
- **Secrets in prose**: a secret after a word.

## 16. Next
- **Not a gap**: other section.
`;

test('the titles are the bold openers of the bullets under Known detection gaps', () => {
    expect(gapTitles(SPEC_TEXT)).toEqual(['Bearer credentials', 'Secrets in prose']);
});

test('an entry must name a bullet of section 15 or be NEW with its bullet title in the note', () => {
    const titles = gapTitles(SPEC_TEXT);
    const fine = [
        gap('a', 'm'),
        { ...gap('b', 'm'), section15: 'NEW', note: 'Secrets in prose: more' },
    ];
    expect(gapProblems(fine, titles)).toEqual([]);
    const bad = [
        { ...gap('c', 'm'), section15: 'Made up' },
        { ...gap('d', 'm'), section15: 'NEW', note: 'No title here' },
        gap('a', 'm'),
        gap('a', 'm'),
    ];
    expect(gapProblems(bad, titles)).toHaveLength(3);
});
