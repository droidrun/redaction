/**
 * The JSON property: a valid JSON document, redacted as text, stays valid JSON, never becomes
 * `[REDACTED:error]` and no planted secret survives. A seeded generator writes the documents (as text, so
 * that a number keeps its digits); every case names its shape.
 */
import { NEUTRAL_KEYS } from '../corpus/families.ts';
import { mulberry32, pick, BASE62, type Rng } from '../corpus/rng.ts';
import type { DiffCase } from '../diff/cases.ts';
import type { Tier } from '../diff/protocol.ts';
import type { Check } from './checks.ts';
import { isWrappable, jsonEscape, secretSegments } from './contexts.ts';
import type { VectorEntry } from './vectors.ts';

export const DEFAULT_SEED = 0x5eed;
export const PROPERTY_CASES = 2400;
/** Nesting of a generated document: the object that holds the planted entry, up to two wrappers around it and
 *  the one container of a `container-value`. */
const WRAPPER_LEVELS = 2;
const SECRET_KEYS = ['password', 'token', 'secret', 'pin', 'auth', 'credentials', 'mnemonic'];
const DIGITS = '0123456789';
/** Plain words for the values around a planted secret: none of them is a rule's business. */
const PLAIN_WORDS = ['alpha', 'report', 'summary', 'north', 'ready', 'queued', 'blue', 'ledger', 'draft'];
/** Words a keyword rule reads as a label when a JSON string value ends with one of them. */
const KEYWORD_TAILS = ['Token :', 'password =', 'secret:', 'api key ='];
const TIERS: Tier[] = ['standard', 'full'];

type Planted = { value: string; secrets: string[] };
type Shape = { id: string; make: (rng: Rng, vectors: VectorEntry[]) => Planted };

function digits(rng: Rng, length: number): string {
    const first = pick(rng, [...'123456789']);
    return first + Array.from({ length: length - 1 }, () => pick(rng, [...DIGITS])).join('');
}

function secretText(rng: Rng): string {
    const length = 10 + Math.floor(rng() * 14);
    return Array.from({ length }, () => pick(rng, [...BASE62])).join('');
}

/** A number written the way JSON allows (integer, negative, float, exponent) and its digits. */
function numberText(rng: Rng): { text: string; core: string } {
    const core = digits(rng, 6 + Math.floor(rng() * 6));
    const forms = [core, `-${core}`, `${core}.${digits(rng, 3)}`, `${core}e+${digits(rng, 1)}`];
    return { text: pick(rng, forms), core };
}

function neutralKey(rng: Rng): string {
    return pick(rng, NEUTRAL_KEYS);
}

function plainPhrase(rng: Rng): string {
    return `${pick(rng, PLAIN_WORDS)} ${pick(rng, PLAIN_WORDS)}`;
}

function neutralValue(rng: Rng): string {
    const roll = rng();
    if (roll < 0.3) return String(Math.floor(rng() * 9999));
    if (roll < 0.45) return pick(rng, ['true', 'false', 'null']);
    if (roll < 0.6) return `-${Math.floor(rng() * 999)}.${Math.floor(rng() * 99)}`;
    return JSON.stringify(plainPhrase(rng));
}

const SHAPES: Shape[] = [
    {
        id: 'plain-string',
        make: (rng) => ({ value: JSON.stringify(plainPhrase(rng)), secrets: [] }),
    },
    {
        id: 'keyword-tail',
        make: (rng) => ({
            value: JSON.stringify(`${pick(rng, PLAIN_WORDS)} ${pick(rng, KEYWORD_TAILS)}`),
            secrets: [],
        }),
    },
    {
        id: 'secret-string',
        make: (rng) => {
            const secret = secretText(rng);
            return { value: JSON.stringify(secret), secrets: [secret] };
        },
    },
    {
        id: 'numeric-secret',
        make: (rng) => {
            const number = numberText(rng);
            return { value: number.text, secrets: [number.core] };
        },
    },
    {
        id: 'long-number',
        make: (rng) => {
            const number = digits(rng, 18 + Math.floor(rng() * 6));
            return { value: number, secrets: [number] };
        },
    },
    {
        id: 'container-value',
        make: (rng) => {
            const [first, second] = [secretText(rng), secretText(rng)];
            const shape = Math.floor(rng() * 2);
            const value =
                shape === 0
                    ? `{"value":${JSON.stringify(first)},"extra":${JSON.stringify(second)}}`
                    : `[${JSON.stringify(first)},${JSON.stringify(second)}]`;
            return { value, secrets: [first, second] };
        },
    },
    {
        id: 'escape-adjacent',
        make: (rng) => {
            const secret = secretText(rng);
            const edges = pick(rng, ['\\"', '\\\\', '\\n', '\\"\\\\', '\\u00e9']);
            return { value: `"${edges}${secret}${edges}"`, secrets: [secret] };
        },
    },
    {
        id: 'secret-list',
        make: (rng) => {
            const secrets = [secretText(rng), secretText(rng), secretText(rng)];
            return { value: `[${secrets.map((item) => JSON.stringify(item)).join(',')}]`, secrets };
        },
    },
];

type Entry = { key: string; value: string };

/** A document: a neutral entry beside the planted one, the whole wrapped in up to WRAPPER_LEVELS levels. */
function documentText(rng: Rng, entry: Entry): string {
    const levels = Math.floor(rng() * (WRAPPER_LEVELS + 1));
    const neutral = { key: neutralKey(rng), value: neutralValue(rng) };
    const entries = rng() < 0.5 ? [entry, neutral] : [neutral, entry];
    let text = `{${entries.map((item) => `${JSON.stringify(item.key)}:${item.value}`).join(',')}}`;
    for (let level = 0; level < levels; level++) {
        text = rng() < 0.5 ? `[${neutralValue(rng)},${text}]` : `{"wrap":${text}}`;
    }
    return text;
}

function shapeCase(shape: Shape, index: number, rng: Rng, vectors: VectorEntry[]): DiffCase {
    const planted = shape.make(rng, vectors);
    const secretKey = planted.secrets.length > 0;
    const key = secretKey ? pick(rng, SECRET_KEYS) : neutralKey(rng);
    const input = documentText(rng, { key, value: planted.value });
    return {
        id: `json-property:${shape.id}:${secretKey ? key : '-'}:${index}`,
        family: 'json-property',
        kind: 'text',
        input,
        opts: {},
        checks: {
            standard: { kind: 'json', secrets: planted.secrets },
            full: { kind: 'json', secrets: planted.secrets },
        },
    };
}

/** The checks of a vector's must-hit segments per tier, the segments written as a JSON string holds them. A
 *  segment that the rest of the document also holds (`false` beside a neutral `false`) proves nothing. */
function vectorChecks(vector: VectorEntry, around: string): Partial<Record<Tier, Check>> {
    const checks: Partial<Record<Tier, Check>> = {};
    for (const tier of TIERS) {
        const expected = vector.expected[tier];
        if (typeof expected !== 'string' || expected === vector.input) continue;
        const segments = (secretSegments(vector.input as string, expected) ?? []).map(jsonEscape);
        const secrets = segments.filter((segment) => !around.includes(segment));
        if (secrets.length > 0) checks[tier] = { kind: 'json', secrets };
    }
    return checks;
}

/** A vector input as a string value, in the vector's own mode: its secret segments must be gone. */
function vectorCase(vector: VectorEntry, rng: Rng): DiffCase | undefined {
    const value = JSON.stringify(vector.input);
    const input = documentText(rng, { key: neutralKey(rng), value });
    const checks = vectorChecks(vector, input.replace(value, '""'));
    if (Object.keys(checks).length === 0) return undefined;
    return {
        id: `json-property:vector-string:${vector.file}:${vector.name}`,
        family: 'json-property',
        kind: 'text',
        input,
        opts: vector.opts.pii === undefined ? {} : { pii: vector.opts.pii },
        modes: [vector.mode],
        checks,
    };
}

/** At least `count` documents from `seed`: the shapes in turn, then the must-hit vector inputs. */
export function propertyCases(seed: number, vectors: VectorEntry[], count = PROPERTY_CASES): DiffCase[] {
    const rng = mulberry32(seed);
    const cases: DiffCase[] = [];
    for (let index = 0; index < count; index++) {
        cases.push(shapeCase(SHAPES[index % SHAPES.length] as Shape, index, rng, vectors));
    }
    for (const vector of vectors.filter(isWrappable)) {
        const made = vectorCase(vector, rng);
        if (made !== undefined) cases.push(made);
    }
    return cases;
}

export const SHAPE_IDS = [...SHAPES.map((shape) => shape.id), 'vector-string'];
