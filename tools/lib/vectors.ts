/**
 * The conformance vectors (spec/vectors/*.json) as typed entries: what the context matrix, the must-stay
 * corpus and the JSON property take their inputs and expectations from. The loader of the TypeScript
 * package's own test (`ts/src/vectors.test.ts`) reads the same fields.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { Tier } from '../diff/protocol.ts';
import { expandGen, type GenSpec } from '../corpus/types.ts';

export const VECTORS_DIR = resolve(import.meta.dir, '..', '..', 'spec', 'vectors');

/** The file whose cases are ordinary text that must come back unchanged. */
export const MUST_STAY_FILE = 'false-positives';

type RawCase = {
    name: string;
    input?: unknown;
    inputGen?: GenSpec;
    mode?: 'compat' | 'strict';
    opts?: { maxChars?: number; maxDepth?: number; maxNodes?: number; pii?: boolean };
    expected?: unknown;
    expectedSync?: unknown;
    expectedAsync?: unknown;
    expectedGenSync?: GenSpec;
    expectedGenAsync?: GenSpec;
};

export type VectorOpts = NonNullable<RawCase['opts']>;

export type VectorEntry = {
    file: string;
    /** The position in the file's `cases`. */
    index: number;
    name: string;
    input: unknown;
    mode: 'compat' | 'strict';
    opts: VectorOpts;
    /** The expected output per tier: standard is the sync entry point, full the async one. */
    expected: Record<Tier, unknown>;
    mustStay: boolean;
    /** The case sets no mode, no options and no generated input: its input is an ordinary corpus input. */
    plain: boolean;
};

function isPlain(raw: RawCase): boolean {
    return raw.mode === undefined && raw.opts === undefined && raw.inputGen === undefined;
}

function expectedFor(raw: RawCase, tier: Tier): unknown {
    if (Object.hasOwn(raw, 'expected')) return raw.expected;
    const generated = tier === 'standard' ? raw.expectedGenSync : raw.expectedGenAsync;
    if (generated !== undefined) return expandGen(generated);
    return tier === 'standard' ? raw.expectedSync : raw.expectedAsync;
}

export function loadVectors(dir = VECTORS_DIR): VectorEntry[] {
    const files = readdirSync(dir)
        .filter((name) => name.endsWith('.json'))
        .sort();
    return files.flatMap((name) => {
        const file = name.replace(/\.json$/, '');
        const parsed = JSON.parse(readFileSync(join(dir, name), 'utf8')) as { cases: RawCase[] };
        return parsed.cases.map((raw, index) => ({
            file,
            index,
            name: raw.name,
            input: raw.inputGen === undefined ? raw.input : expandGen(raw.inputGen),
            mode: raw.mode ?? 'compat',
            opts: raw.opts ?? {},
            expected: { standard: expectedFor(raw, 'standard'), full: expectedFor(raw, 'full') },
            mustStay: file === MUST_STAY_FILE,
            plain: isPlain(raw),
        }));
    });
}
