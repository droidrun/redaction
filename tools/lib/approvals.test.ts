/**
 * approvals.test.ts — spec/changes/unreleased.json against its schema: an approved leak needs a narrow
 * case (an exact id, or a pattern whose first `*` comes after the vector file and the case name).
 */
import { expect, test } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { readChecked } from './json-files.ts';

const SCHEMA = resolve(import.meta.dir, '..', '..', 'spec', 'schema', 'changes.schema.json');

function accepted(cls: string, pattern: string): boolean {
    const dir = mkdtempSync(join(tmpdir(), 'approvals-'));
    const file = join(dir, 'unreleased.json');
    const entry = { class: cls, mode: 'compat', case: pattern, reason: 'because' };
    writeFileSync(file, JSON.stringify({ baseline: 'v0.4.1', entries: [entry] }));
    try {
        readChecked(file, SCHEMA);
        return true;
    } catch {
        return false;
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

test('a leak approval may name one case id', () => {
    expect(accepted('leak', 'vector:pii:Code date stays visible')).toBe(true);
    expect(accepted('leak', 'matrix:pii:Code date stays visible:plain:compat')).toBe(true);
});

test('a leak approval may end in a pattern after the vector file and the case name', () => {
    expect(accepted('leak', 'matrix:pii:Code date stays visible:*')).toBe(true);
});

test('a leak approval with a broader pattern is rejected', () => {
    expect(accepted('leak', '*')).toBe(false);
    expect(accepted('leak', 'matrix:*')).toBe(false);
    expect(accepted('leak', 'matrix:pii:*')).toBe(false);
    expect(accepted('leak', 'matrix:pii:Code date*')).toBe(false);
    expect(accepted('leak', 'vector:*')).toBe(false);
});

test('the other classes keep any pattern', () => {
    expect(accepted('widened', 'matrix:pii:*')).toBe(true);
    expect(accepted('relabelled', '*')).toBe(true);
});
