/**
 * The cases of the differential test, all seeded and deterministic: the golden corpus families
 * (tools/corpus), the inputs of every spec vector file, the upstream secretlint fixtures, the attack
 * units of the scaling test at small sizes, and a differential family of random mixes of all of those
 * with astral characters and lone surrogates, and the context matrix: every text vector inside 12 wrappers
 * (tools/lib/contexts.ts). `vectorFileCases` are the vectors themselves, with their file and name, for the
 * release gate.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { CONTEXTS, jsonValue, marker, NEUTRAL_KEYS, SECRET_KEYS, WORDS } from '../corpus/families.ts';
import { generateCorpus } from '../corpus/generate.ts';
import { mulberry32, pick, type Rng } from '../corpus/rng.ts';
import { FORMAT_SAMPLES, SCANNER_SAMPLES } from '../corpus/samples.ts';
import { caseInput, type CaseOpts } from '../corpus/types.ts';
import { attacksFor, attackText } from '../lib/attacks.ts';
import type { Check } from '../lib/checks.ts';
import { matrixCases } from '../lib/contexts.ts';
import { readSpecDir } from '../lib/spec-patterns.ts';
import { loadVectors } from '../lib/vectors.ts';
import type { Kind, Mode, RequestOpts, Tier } from './protocol.ts';

const ROOT = resolve(import.meta.dir, '..', '..');
const SPEC = join(ROOT, 'spec');
/** A text longer than this (UTF-16 units) is left out: the big cap cases are in the golden replays. */
const MAX_UNITS = 300_000;
const MIX_CASES = 3000;
const MIX_SEED = 0xd1ff3;
const JSON_TEXT_CASES = 800;
const JSON_TEXT_SEED = 0xd1ff4;
const ATTACK_SIZES = [2_000, 20_000];

/** The full tier in compat mode has no length, depth or node limit (SPEC 9.4): a language may refuse the
 *  options and TypeScript ignores them, so they are left out of those requests. The other options stay. */
const LIMIT_OPTIONS = ['maxChars', 'maxDepth', 'maxNodes'] as const;

export function optsFor(opts: RequestOpts, tier: Tier, mode: Mode): RequestOpts {
    if (tier !== 'full' || mode !== 'compat') return opts;
    const kept = { ...opts };
    for (const name of LIMIT_OPTIONS) delete kept[name];
    return kept;
}

export type DiffCase = {
    id: string;
    family: string;
    kind: Kind;
    input: unknown;
    opts: RequestOpts;
    /** Only these modes (a vector case names its mode); default both. */
    modes?: Mode[];
    /** The input is ordinary text of the must-stay corpus: the candidate must not change it. */
    mustStay?: boolean;
    /** Absolute checks of the candidate's output per tier (the matrix and the JSON property). */
    checks?: Partial<Record<Tier, Check>>;
};

function requestOpts(opts: CaseOpts | undefined): RequestOpts {
    return opts === undefined ? {} : { ...opts };
}

function kindOf(input: unknown): Kind {
    return typeof input === 'string' ? 'text' : 'json';
}

function tooLong(input: unknown): boolean {
    return typeof input === 'string' && input.length > MAX_UNITS;
}

function corpusCases(): DiffCase[] {
    const plain = loadVectors(join(SPEC, 'vectors')).filter((vector) => vector.plain);
    return generateCorpus(plain.map((vector) => vector.input)).flatMap((item) => {
        const input = caseInput(item);
        if (tooLong(input)) return [];
        return [
            { id: item.id, family: item.family, kind: kindOf(input), input, opts: requestOpts(item.opts) },
        ];
    });
}

/** The vector cases that set a mode, limits or a generated input (the plain ones are corpus cases). */
function vectorCases(): DiffCase[] {
    const special = loadVectors(join(SPEC, 'vectors')).filter((vector) => !vector.plain);
    return special.flatMap((vector) => {
        if (tooLong(vector.input)) return [];
        return [
            {
                id: `${vector.file}-${vector.index}`,
                family: 'vector-mode',
                kind: kindOf(vector.input),
                input: vector.input,
                opts: vector.opts,
                modes: [vector.mode],
            },
        ];
    });
}

/** Names of the case directories (`ng.*` positive, `ok.*` negative) holding an upstream fixture input. */
const FIXTURE_DIR = /^(ng|ok)\./;
const FIXTURE_INPUT = /^input/;

/** The `input*` file of every `ng.*` and `ok.*` case directory of the secretlint fixtures. */
function fixtureCases(): DiffCase[] {
    const base = join(SPEC, 'corpus', 'secretlint-13.0.4');
    const cases: DiffCase[] = [];
    for (const rule of readdirSync(base).sort()) {
        const ruleDir = join(base, rule);
        if (!statSync(ruleDir).isDirectory()) continue;
        for (const name of readdirSync(ruleDir).sort()) {
            const caseDir = join(ruleDir, name);
            if (!FIXTURE_DIR.test(name) || !statSync(caseDir).isDirectory()) continue;
            for (const file of readdirSync(caseDir).sort()) {
                const path = join(caseDir, file);
                if (!FIXTURE_INPUT.test(file) || !statSync(path).isFile()) continue;
                if (statSync(path).size > MAX_UNITS) continue;
                const text = readFileSync(path, 'utf8');
                const id = `${rule}/${name}/${file}`;
                cases.push({ id, family: 'secretlint-fixture', kind: 'text', input: text, opts: {} });
                cases.push({
                    id: `${id}#json`,
                    family: 'secretlint-fixture',
                    kind: 'json',
                    input: { log: text },
                    opts: {},
                });
            }
        }
    }
    return cases;
}

function attackCases(): DiffCase[] {
    const cases: DiffCase[] = [];
    attacksFor(readSpecDir(SPEC)).forEach((attack, index) => {
        for (const size of ATTACK_SIZES) {
            const text = attackText(attack, size);
            cases.push({
                id: `attack-${index}-${size}`,
                family: 'attack',
                kind: 'text',
                input: text,
                opts: {},
            });
        }
        cases.push({
            id: `attack-${index}-json`,
            family: 'attack',
            kind: 'json',
            input: { body: attackText(attack, 2_000), password: 'Zq9abcDEF123ghi_x' },
            opts: {},
        });
    });
    return cases;
}

const STRICT_PII_INPUTS = [
    'Paid with 4111-1111-1111-1111; account DE89-3704-0044-0532-0130-00; Code: AB12CD; phone +44 7700 900123; seed: pipe, hour, maid',
    {
        log: 'IMEI 490154203237518; DE88-3704-0044-0532-0130-00; Exception Code: EX1234; phone 030 12345678',
        seed: 'pipe, hour, maid',
        recoveryPhrase: ['pipe', 'hour', 'maid'],
    },
    `${'seed: ["pipe", "hour", nope], Code: ABCD1; '.repeat(400)}\nseed: ["pipe", "hour", "maid"]`,
    `${'DE89-3704-0044-0532-0130-0x0; trace #4111111111111111; Error: Code: EX1234; '.repeat(200)}\nDE89-3704-0044-0532-0130-00 4111111111111111`,
    `mnemonic: pipe, ${`hour; 'maid' [able] `.repeat(1_000)}frown; status=ok`,
];

const ASTRAL = [
    '\u{1f600}',
    '\u{1f511}',
    '\u{10ffff}',
    '\ud83d',
    '\ude00',
    '\ud800\ud800',
    'é',
    'é',
    'K',
    '﻿',
];
const SEPARATORS = [' ', '\n', '\t', ' ', ' ', ' ', ', ', '="', '=', ': ', '&', '?', '\\"', '"'];

function pieces(rng: Rng): string[] {
    const attacks = attacksFor(readSpecDir(SPEC)).map((attack) => attack.unit);
    return [
        ...FORMAT_SAMPLES,
        ...SCANNER_SAMPLES,
        ...attacks,
        ...WORDS,
        ...ASTRAL,
        ...CONTEXTS.map((context) => context(marker(rng))),
    ];
}

function mixText(rng: Rng, parts: readonly string[]): string {
    const count = 2 + Math.floor(rng() * 11);
    let text = '';
    for (let i = 0; i < count; i++) text += pick(rng, parts) + pick(rng, SEPARATORS);
    return text;
}

/** Random mixes: free text, text in a JSON value under secret and neutral keys, and generated JSON values. */
function mixCases(): DiffCase[] {
    const rng = mulberry32(MIX_SEED);
    const parts = pieces(rng);
    const keys = [...SECRET_KEYS, ...NEUTRAL_KEYS];
    const cases: DiffCase[] = [];
    for (let i = 0; i < MIX_CASES; i++) {
        const roll = rng();
        if (roll < 0.45) {
            cases.push({
                id: `mix-${i}`,
                family: 'mix-text',
                kind: 'text',
                input: mixText(rng, parts),
                opts: {},
            });
        } else if (roll < 0.8) {
            const input = {
                [pick(rng, keys)]: mixText(rng, parts),
                [pick(rng, keys)]: [mixText(rng, parts)],
            };
            cases.push({ id: `mix-${i}`, family: 'mix-json', kind: 'json', input, opts: {} });
        } else {
            cases.push({
                id: `mix-${i}`,
                family: 'mix-value',
                kind: 'json',
                input: jsonValue(rng, 4),
                opts: {},
            });
        }
    }
    return cases;
}

/** Every vector of spec/vectors as `vector:FILE:CASE`, in its own mode and options, whatever its size. */
export function vectorFileCases(): DiffCase[] {
    return loadVectors(join(SPEC, 'vectors')).map((vector) => ({
        id: `vector:${vector.file}:${vector.name}`,
        family: 'vector-file',
        kind: kindOf(vector.input),
        input: vector.input,
        opts: vector.opts,
        modes: [vector.mode],
        mustStay: vector.mustStay,
    }));
}

/** The vectors in their wrappers: the wrapper chooses text or JSON, the vector chooses mode and options. */
function contextCases(): DiffCase[] {
    return matrixCases(loadVectors(join(SPEC, 'vectors'))).map((item) => ({
        id: item.id,
        family: 'matrix',
        kind: item.kind,
        input: item.input,
        opts: item.opts,
        modes: [item.mode],
        mustStay: item.mustStay,
        checks: item.checks,
    }));
}

const JSON_TEXT_KEYS = [...SECRET_KEYS, ...NEUTRAL_KEYS, 'mnemonic', 'seed', 'tokens', 'auth', 'credentials', 'pin'];
const JSON_TEXT_NUMBERS = [-12.5e3, 0.674, 12786e5, 123456789012345680, 4111111111111111, 1234, true, false, null];

function jsonTextLeaf(rng: Rng, parts: readonly string[]): unknown {
    const roll = rng();
    if (roll < 0.15) return Math.floor(rng() * 10 ** (1 + Math.floor(rng() * 17)));
    if (roll < 0.3) return pick(rng, JSON_TEXT_NUMBERS);
    return mixText(rng, parts);
}

function jsonTextValue(rng: Rng, parts: readonly string[], depth: number): unknown {
    const roll = rng();
    if (depth === 0 || roll < 0.4) return jsonTextLeaf(rng, parts);
    const length = 1 + Math.floor(rng() * 3);
    if (roll < 0.7) return Array.from({ length }, () => jsonTextValue(rng, parts, depth - 1));
    const entries = Array.from({ length }, () => [pick(rng, JSON_TEXT_KEYS), jsonTextValue(rng, parts, depth - 1)]);
    return Object.fromEntries(entries);
}

/** Serialized JSON documents as texts: hits on whole values, on number tokens and inside escapes. */
function jsonTextCases(): DiffCase[] {
    const rng = mulberry32(JSON_TEXT_SEED);
    const parts = pieces(rng);
    return Array.from({ length: JSON_TEXT_CASES }, (_, i): DiffCase => {
        const input = JSON.stringify(jsonTextValue(rng, parts, 4), null, i % 3 === 0 ? 1 : undefined);
        return { id: `json-text-${i}`, family: 'json-text', kind: 'text', input, opts: { pii: i % 2 === 0 } };
    });
}

export function allCases(): DiffCase[] {
    const strictPii = STRICT_PII_INPUTS.map((input, index): DiffCase => ({
        id: `strict-pii-${index}`, family: 'strict-pii', kind: kindOf(input), input, opts: { pii: true }, modes: ['strict'],
    }));
    const cases = [
        ...corpusCases(),
        ...vectorCases(),
        ...fixtureCases(),
        ...attackCases(),
        ...mixCases(),
        ...jsonTextCases(),
        ...strictPii,
        ...contextCases(),
    ];
    const ids = new Set(cases.map((item) => item.id));
    if (ids.size !== cases.length) throw new Error('duplicate case ids');
    return cases;
}
