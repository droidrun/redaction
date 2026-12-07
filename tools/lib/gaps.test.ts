/**
 * gaps.test.ts — the both-ways check of spec/gaps.json: a failure that no entry covers, an entry that no
 * failure matches, the fail-closed placeholder that no entry can cover, and the tie of each entry to SPEC
 * section 15.
 */
import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { GAP_KINDS } from './checks.ts';
import { gapProblems, gapTitles, judgeGaps, type Failure, type Gap } from './gaps.ts';

const gap = (id: string, match: string, check: Gap['check'] = 'matrix'): Gap => ({
    id,
    check,
    match,
    modes: ['compat', 'strict', 'pii'],
    kinds: ['secret-visible'],
    section15: 'Bearer credentials',
    note: 'n',
});

const failure = (id: string, kind: Failure['kind'] = 'secret-visible'): Failure => ({
    id,
    check: id.startsWith('matrix:') ? 'matrix' : 'json-property',
    tier: 'standard',
    mode: 'compat',
    pii: false,
    kind,
    reason: 'visible',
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
    const judged = judgeGaps([failure('json-property:numeric-secret:pin:1', 'error-placeholder')], [entry]);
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

test('an entry covers the modes it names, not another mode of the same case', () => {
    const entry = { ...gap('a', 'json-property:*:token:*', 'json-property'), modes: ['compat' as const] };
    const compat = failure('json-property:secret-string:token:2');
    const strict = { ...compat, mode: 'strict' as const };
    const piiRun = { ...strict, pii: true };
    expect(judgeGaps([compat], [entry]).unknown).toEqual([]);
    expect(judgeGaps([strict], [entry]).unknown).toEqual([strict]);
    expect(judgeGaps([piiRun], [entry]).unknown).toEqual([piiRun]);
    const named = { ...entry, modes: ['pii' as const] };
    expect(judgeGaps([piiRun], [named]).unknown).toEqual([]);
});

test('a compat secret-visible entry does not cover a strict invalid-json failure on the same id', () => {
    const entry = { ...gap('a', 'json-property:*:token:*', 'json-property'), modes: ['compat' as const] };
    const visible = failure('json-property:secret-string:token:2');
    const broken = { ...visible, mode: 'strict' as const, kind: 'invalid-json' as const };
    const judged = judgeGaps([visible, broken], [entry]);
    expect(judged.unknown).toEqual([broken]);
    expect(judged.known.get(entry)).toEqual([visible]);
});

test('an entry covers the kinds it names only', () => {
    const entry = gap('a', 'json-property:*', 'json-property');
    const broken = failure('json-property:secret-string:token:2', 'invalid-json');
    expect(judgeGaps([broken], [entry]).unknown).toEqual([broken]);
});

test('the kinds of the schema are the kinds the checks emit', () => {
    const path = join(import.meta.dir, '..', '..', 'spec', 'schema', 'gaps.schema.json');
    const schema = JSON.parse(readFileSync(path, 'utf8'));
    expect(schema.properties.gaps.items.properties.kinds.items.enum).toEqual([...GAP_KINDS]);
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
