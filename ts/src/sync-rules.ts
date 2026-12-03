/**
 * sync-rules.ts — the deterministic rule set, and the ONE rule
 * source of both entry points (the async path adds the full-tier rules of
 * `full-rules.ts` on top). The rules, their order and their parameters are the spec's
 * (`spec/rules.json`: `pipeline`, edited by `strict` in strict mode, then `pii` when asked for); this
 * module only runs them: each rule kind maps to one interpreter under `algorithms/`.
 *
 * Every rule is linear-time or bounded per candidate. Only ranges leave this
 * module; it never logs or returns matched text.
 */
import { prepareIban, type IbanShape } from './algorithms/iban.js';
import { prepareMnemonic } from './algorithms/mnemonic.js';
import { collectHits, prepareRules, type PreparedRule } from './algorithms/registry.js';
import { dedupeRanges, type Hit } from './hits.js';
import type { JsonScan } from './json-tokens.js';
import type { RedactMode } from './mode.js';
import type { Range } from './portable.js';
import { ALGORITHMS_SPEC, RULES_SPEC, strictRules } from './spec.js';

/** What decides the rule list of a scan: the failure mode and the opt-in `pii` group. */
export type DetectOpts = { mode?: RedactMode; pii?: boolean };

/** Below this length `compat` without `pii` scans nothing (v0.2.0); `strict` and `pii` scan every text. */
const COMPAT_MIN_LENGTH = ALGORITHMS_SPEC.text.minScanLength;

/** The shortest text (or object key) a scan looks at (SPEC 9.1). */
export function scanFloor(opts: DetectOpts): number {
    return opts.mode === 'strict' || opts.pii === true ? 0 : COMPAT_MIN_LENGTH;
}

type PiiRule = PreparedRule | { ruleId: string; scanIban: ReturnType<typeof prepareIban> };

const PII = RULES_SPEC.pii.flatMap<PiiRule>((rule) =>
    rule.kind === 'iban'
        ? [{ ruleId: rule.id, scanIban: prepareIban(rule as Parameters<typeof prepareIban>[0]) }]
        : prepareRules([rule]),
);
const mnemonicRules = RULES_SPEC.pipeline.filter((rule) => rule.kind === 'mnemonic');
const mnemonic = mnemonicRules[0];
if (mnemonic === undefined || mnemonicRules.length !== 1) throw new Error('redaction spec needs exactly one mnemonic rule');
const MNEMONIC_ID = mnemonic.id;
const scanMnemonic = prepareMnemonic(mnemonic as Parameters<typeof prepareMnemonic>[0]);
const standard = RULES_SPEC.pipeline.filter((rule) => rule.kind !== 'mnemonic');
const COMPAT = prepareRules(standard);
const STRICT = prepareRules(strictRules(standard));
const RULE_LISTS: Record<RedactMode, PreparedRule[]> = { compat: COMPAT, strict: STRICT };

function collectPiiHits(text: string): Hit[] {
    const hits: Hit[] = [];
    let shapes: IbanShape[] = [];
    const whole: Range[] = [[0, text.length]];
    let segments = whole;
    for (const rule of PII) {
        if ('scanIban' in rule) {
            shapes = rule.scanIban(text);
            let start = 0;
            segments = [];
            for (const { range, valid } of shapes) {
                if (!valid) continue;
                hits.push({ ruleId: rule.ruleId, range });
                if (start < range[0]) segments.push([start, range[0]]);
                start = Math.max(start, range[1]);
            }
            if (start < text.length) segments.push([start, text.length]);
            continue;
        }
        const numeric = rule.ruleId === 'phone' || rule.ruleId === 'card';
        let nextShape = 0;
        for (const [offset, limit] of numeric ? segments : whole) {
            for (const [start, end] of rule.scan(text.slice(offset, limit))) {
                const range: Range = [offset + start, offset + end];
                if (numeric) {
                    // Both the scanner and the IBAN envelopes run in ascending start order.
                    let shape = shapes[nextShape];
                    while (shape !== undefined && shape.range[1] <= range[0]) shape = shapes[++nextShape];
                    if (shape !== undefined && shape.range[0] < range[1]) continue;
                }
                hits.push({ ruleId: rule.ruleId, range });
            }
        }
    }
    return hits;
}

/** Every secret range the deterministic rules find in `text`, overlapping
 *  ranges merged. Earlier rules win equal starts (the merged hit keeps the first
 *  rule's id). */
export function detectSyncHits(text: string, opts: DetectOpts = {}, full: readonly Hit[] = [], scanJson?: JsonScan): Hit[] {
    if (text.length < scanFloor(opts)) return [];
    const hits = collectHits(RULE_LISTS[opts.mode ?? 'compat'], text);
    const pii = opts.pii === true ? collectPiiHits(text) : [];
    const selected = dedupeRanges([...full, ...hits, ...pii]).map((hit) => hit.range);
    const mnemonicHits = scanMnemonic(text, selected, scanJson).map((range) => ({ ruleId: MNEMONIC_ID, range }));
    return dedupeRanges([...full, ...hits, ...mnemonicHits, ...pii]);
}
