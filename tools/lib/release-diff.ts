/**
 * The logic of the release gate (tools/release-diff.ts), free of processes and files so that it is tested
 * with literal fixtures:
 *
 *  - alignment: an output is split by the placeholder grammar and its literal segments are matched in order
 *    against the input; what lies between them is the redacted ranges, each with its placeholder;
 *  - classification: the ranges of the last release and of the candidate over the same input give `leak`,
 *    `widened`, `relabelled` or `unaligned`; the must-stay corpus gives `must-stay`;
 *  - approvals: `spec/changes/unreleased.json` entries that turn a finding into an approved change; an
 *    entry that matches no finding is stale.
 */
import type { Mode } from '../diff/protocol.ts';
import { isWholePlaceholder, ruleOf, splitPlaceholders, suffixOf } from './placeholder.ts';
import { isJsonDocument, syntaxOf, type Syntax } from './json-syntax.ts';

/** A redacted range of one atom (a text, a string leaf, a key or a number leaf): units `start` to `end`. */
export type Span = { start: number; end: number; label: string };
/** The spans by atom: the whole input of a text, or the path of a leaf or key of a JSON value. */
export type Coverage = Map<string, Span[]>;

/** A mode with or without the `pii` option: the columns of the report. */
export type Column = 'compat' | 'compat+pii' | 'strict' | 'strict+pii';
export type FindingClass = 'leak' | 'must-stay' | 'widened' | 'relabelled' | 'unaligned';
export type Finding = { cls: FindingClass; rules: string[]; detail: string };
export type RunFinding = { id: string; tier: string; mode: Mode; pii: boolean; finding: Finding };
export type Approval = { class: FindingClass; mode: Mode; case: string; reason: string };

export function columnOf(mode: Mode, pii: boolean): Column {
    return pii ? `${mode}+pii` : mode;
}

const DETAIL_UNITS = 60;

export function clip(text: string, length = DETAIL_UNITS): string {
    return text.length > length ? `${text.slice(0, length)}…` : text;
}

/** The start of every literal after the first, or null. The first literal is a prefix, the last a suffix,
 *  the ones between are found left to right, each leaving a non-empty range before it. The leftmost choice
 *  for a literal leaves the most room for the rest, so when this fails no alignment exists. */
function literalStarts(input: string, literals: string[], first: number, tailStart: number): number[] | null {
    const last = literals.length - 1;
    const starts: number[] = [];
    let at = first;
    for (let i = 1; i < last; i++) {
        const literal = literals[i] as string;
        const found = input.indexOf(literal, at + 1);
        if (found === -1 || found + literal.length >= tailStart) return null;
        starts.push(found);
        at = found + literal.length;
    }
    if (tailStart <= at) return null;
    starts.push(tailStart);
    return starts;
}

/** The range of every placeholder of `output`, or null when the literal segments do not fit. */
function rangesOf(input: string, literals: string[], placeholders: string[]): Span[] | null {
    const head = literals[0] as string;
    const tail = literals[placeholders.length] as string;
    if (!input.startsWith(head) || !input.endsWith(tail)) return null;
    const starts = literalStarts(input, literals, head.length, input.length - tail.length);
    if (starts === null) return null;
    const spans: Span[] = [];
    let from = head.length;
    placeholders.forEach((label, index) => {
        const end = starts[index] as number;
        spans.push({ start: from, end, label });
        from = end + (literals[index + 1] as string).length;
    });
    return spans;
}

const QUOTE = '"';
/** More quoted placeholders than this are tried as all quoted or none. */
const MAX_QUOTE_CHOICES = 8;

/** The placeholders that the output wrote between two quotes. */
function quotedPlaceholders(literals: string[]): number[] {
    const found: number[] = [];
    for (let index = 0; index + 1 < literals.length; index++) {
        const before = literals[index] as string;
        const after = literals[index + 1] as string;
        if (before.endsWith(QUOTE) && after.startsWith(QUOTE)) found.push(index);
    }
    return found;
}

/** Every non-empty choice of placeholders whose quotes belong to the placeholder, the largest first. */
function quoteChoices(quoted: number[]): number[][] {
    if (quoted.length > MAX_QUOTE_CHOICES) return [quoted];
    const choices: number[][] = [];
    for (let mask = (1 << quoted.length) - 1; mask > 0; mask--) {
        choices.push(quoted.filter((_, bit) => (mask >> bit) & 1));
    }
    return choices;
}

/** The literals of an output without the quotes that the chosen placeholders carry, or null when two
 *  placeholders would take the same quote. */
function withoutQuotes(literals: string[], chosen: number[]): string[] | null {
    const cut = literals.map((literal) => ({ literal, head: false, tail: false }));
    for (const index of chosen) {
        (cut[index] as { tail: boolean }).tail = true;
        (cut[index + 1] as { head: boolean }).head = true;
    }
    const taken = (item: { head: boolean; tail: boolean }): number => Number(item.head) + Number(item.tail);
    if (cut.some((item) => taken(item) > item.literal.length)) return null;
    return cut.map((item) => {
        const start = item.head ? 1 : 0;
        return item.literal.slice(start, item.literal.length - (item.tail ? 1 : 0));
    });
}

/** A token that a number, a literal or a container of the input stands in for: no string token. */
function isPlainToken(text: string): boolean {
    return !text.startsWith(QUOTE) && isJsonDocument(text);
}

/** The quotes that an output writes around a placeholder for a token that the input had without quotes
 *  (`{"a":123}` gives `{"a":"[REDACTED:x]"}`) belong to the placeholder: the range is the token. */
function quotedRanges(input: string, literals: string[], placeholders: string[]): Span[] | null {
    const quoted = quotedPlaceholders(literals);
    if (quoted.length === 0 || syntaxOf(input) === null) return null;
    for (const chosen of quoteChoices(quoted)) {
        const stripped = withoutQuotes(literals, chosen);
        const ranges = stripped === null ? null : rangesOf(input, stripped, placeholders);
        const tokens = chosen.every((index) => isPlainToken(rangeText(input, ranges, index)));
        if (ranges !== null && tokens) return ranges;
    }
    return null;
}

function rangeText(input: string, ranges: Span[] | null, index: number): string {
    const range = ranges?.[index];
    return range === undefined ? '' : input.slice(range.start, range.end);
}

/** The redacted ranges of `output` over `input` (a text), or null when the literal segments do not fit.
 *  A range whose input text is the placeholder itself was in the input already and is not a redaction.
 *  `jsonText` is for a text that is a JSON document: quotes around a placeholder may be the output's own. */
export function alignText(input: string, output: string, jsonText = false): Span[] | null {
    if (input === output) return [];
    const { literals, placeholders } = splitPlaceholders(output);
    if (placeholders.length === 0) return null;
    const ranges = rangesOf(input, literals, placeholders);
    const found = ranges ?? (jsonText ? quotedRanges(input, literals, placeholders) : null);
    if (found === null) return null;
    return found.filter((range) => input.slice(range.start, range.end) !== range.label);
}

type Path = readonly string[];

function atomId(path: Path): string {
    return JSON.stringify(path);
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function addSpans(coverage: Coverage, path: Path, spans: Span[]): void {
    if (spans.length > 0) coverage.set(atomId(path), spans);
}

/** A value replaced by one placeholder: every atom under it is redacted whole. */
function markWhole(value: unknown, path: Path, label: string, coverage: Coverage): void {
    if (Array.isArray(value)) {
        value.forEach((item, index) => markWhole(item, [...path, `i:${index}`], label, coverage));
        return;
    }
    if (isRecord(value)) {
        for (const [key, item] of Object.entries(value)) {
            addSpans(coverage, [...path, `key:${key}`], [{ start: 0, end: key.length, label }]);
            markWhole(item, [...path, `k:${key}`], label, coverage);
        }
        return;
    }
    const length = typeof value === 'string' ? value.length : String(value).length;
    addSpans(coverage, path, [{ start: 0, end: length, label }]);
}

/** Pairs the keys of an input object with those of its output: equal keys first, the rest in order. */
type Members = Record<string, unknown>;

function pairKeys(input: Members, output: Members): [string, string][] | null {
    const outKeys = Object.keys(output);
    const rest = outKeys.filter((key) => !Object.hasOwn(input, key));
    const lost = Object.keys(input).filter((key) => !Object.hasOwn(output, key));
    if (rest.length !== lost.length) return null;
    const pairs: [string, string][] = Object.keys(input)
        .filter((key) => Object.hasOwn(output, key))
        .map((key): [string, string] => [key, key]);
    lost.forEach((key, index) => pairs.push([key, rest[index] as string]));
    return pairs;
}

/** An output object has the keys of its input in the order of the input, each under its own name or its
 *  replacement: a redaction changes the keys and values, it does not move them. */
function keepsOrder(input: Members, output: Members, pairs: [string, string][]): boolean {
    const renamed = new Map(pairs);
    const expected = Object.keys(input).map((key) => renamed.get(key));
    return Object.keys(output).every((key, index) => key === expected[index]);
}

function walk(input: unknown, output: unknown, path: Path, coverage: Coverage): boolean {
    if (typeof input === 'string' && typeof output === 'string') {
        const spans = alignText(input, output, path.length === 0);
        if (spans === null) return false;
        addSpans(coverage, path, spans);
        return true;
    }
    if (Array.isArray(input) && Array.isArray(output)) {
        if (input.length !== output.length) return false;
        return input.every((item, index) => walk(item, output[index], [...path, `i:${index}`], coverage));
    }
    if (isRecord(input) && isRecord(output)) {
        const pairs = pairKeys(input, output);
        if (pairs === null || !keepsOrder(input, output, pairs)) return false;
        return pairs.every(([inKey, outKey]) => {
            if (inKey !== outKey) {
                const spans = alignText(inKey, outKey);
                if (spans === null) return false;
                addSpans(coverage, [...path, `key:${inKey}`], spans);
            }
            return walk(input[inKey], output[outKey], [...path, `k:${inKey}`], coverage);
        });
    }
    if (typeof output === 'string' && isWholePlaceholder(output)) {
        markWhole(input, path, output, coverage);
        return true;
    }
    return Object.is(input, output);
}

/** The redacted ranges of an output value over its input value, or null when the two do not align. */
export function alignValue(input: unknown, output: unknown): Coverage | null {
    const coverage: Coverage = new Map();
    return walk(input, output, [], coverage) ? coverage : null;
}

function mergedUnits(spans: Span[] | undefined): Array<[number, number]> {
    const sorted = [...(spans ?? [])].sort((a, b) => a.start - b.start);
    const merged: Array<[number, number]> = [];
    for (const span of sorted) {
        const last = merged[merged.length - 1];
        if (last !== undefined && span.start <= last[1]) last[1] = Math.max(last[1], span.end);
        else merged.push([span.start, span.end]);
    }
    return merged;
}

/** The spans of `from` that have a unit outside the spans of `by`. */
function notCovered(from: Span[] | undefined, by: Span[] | undefined): Span[] {
    const units = mergedUnits(by);
    const inside = (span: Span): boolean => units.some(([from, to]) => from <= span.start && span.end <= to);
    return (from ?? []).filter((span) => !inside(span));
}

function atomsOf(...coverages: Coverage[]): string[] {
    return [...new Set(coverages.flatMap((coverage) => [...coverage.keys()]))];
}

function rulesOf(spans: Span[]): string[] {
    return [...new Set(spans.map((span) => ruleOf(span.label)))].sort();
}

/** The input string of an atom (a text, a string leaf, a number leaf or a key of a JSON value). */
function atomText(input: unknown, atom: string): string {
    const path = JSON.parse(atom) as string[];
    let value: unknown = input;
    for (const segment of path) {
        if (segment.startsWith('key:')) return segment.slice(4);
        const key = segment.slice(2);
        value = Array.isArray(value) ? value[Number(key)] : (value as Record<string, unknown>)?.[key];
    }
    return typeof value === 'string' ? value : String(value);
}

/** The input text of a span, for a report line (atoms of a JSON value are named by their path). */
function spanText(input: unknown, atom: string, span: Span): string {
    return clip(atomText(input, atom).slice(span.start, span.end));
}

function labelsKey(spans: Span[] | undefined): string {
    return (spans ?? []).map((span) => `${span.start}-${span.end}-${span.label}`).join(';');
}

const TEXT_ATOM = atomId([]);

function isCovered(units: Array<[number, number]>, unit: number): boolean {
    return units.some(([from, to]) => from <= unit && unit < to);
}

/** A unit of a value in a JSON document: not structure, and not the backslash of an escape sequence. */
function isValueUnit(syntax: Syntax, unit: number): boolean {
    return syntax.structure[unit] === 0 && !syntax.backslashes.has(unit);
}

/** The runs of value units of `spans`. */
function valueSpans(spans: Span[] | undefined, syntax: Syntax): Span[] {
    const kept: Span[] = [];
    for (const span of spans ?? []) {
        let from = -1;
        for (let unit = span.start; unit <= span.end; unit++) {
            const value = unit < span.end && isValueUnit(syntax, unit);
            if (value && from === -1) from = unit;
            if (!value && from !== -1) kept.push({ start: from, end: unit, label: span.label });
            if (!value) from = -1;
        }
    }
    return kept;
}

/** The spans of a baseline cut at the end of the JSON token in which each starts: a string before its
 *  closing quote, a number or literal at its end. What a range covers beyond that cut is over-redaction of
 *  the last release (its hit ran out of the string over the next member), not a secret. A range that starts
 *  between tokens is kept whole. */
function cutAtToken(spans: Span[] | undefined, syntax: Syntax): Span[] | undefined {
    if (spans === undefined) return undefined;
    const cut = spans.map((span) => {
        const end = syntax.tokenEnd[span.start] ?? -1;
        return end === -1 ? span : { ...span, end: Math.min(span.end, end) };
    });
    return cut.filter((span) => span.start < span.end);
}

/** The coverage of the last release as the leak and relabel checks read it. */
function cutCoverage(coverage: Coverage, syntax: Syntax | null): Coverage {
    if (syntax === null) return coverage;
    const spans = cutAtToken(coverage.get(TEXT_ATOM), syntax);
    const cut: Coverage = new Map(coverage);
    if (spans === undefined || spans.length === 0) cut.delete(TEXT_ATOM);
    else cut.set(TEXT_ATOM, spans);
    return cut;
}

/** True when `span` has a unit that `by` does not cover and that is value text of the document: structure
 *  and the backslash of an escape never count, every other unit counts on its own (the escaped character,
 *  each hex digit of a `u` escape). */
function leaksValue(span: Span, by: Span[] | undefined, syntax: Syntax): boolean {
    const units = mergedUnits(by);
    for (let unit = span.start; unit < span.end; unit++) {
        if (isValueUnit(syntax, unit) && !isCovered(units, unit)) return true;
    }
    return false;
}

/** What `from` covers that `by` does not. With the syntax of a text that is a JSON document, only its value
 *  text counts. */
function lostAcross(
    from: Coverage,
    by: Coverage,
    input: unknown,
    syntax: Syntax | null = null,
): Finding | null {
    const found = atomsOf(from, by).flatMap((atom) => {
        const lost = notCovered(from.get(atom), by.get(atom));
        const onlyValues = syntax !== null && atom === TEXT_ATOM;
        const leaked = onlyValues ? lost.filter((span) => leaksValue(span, by.get(atom), syntax)) : lost;
        return leaked.map((span) => ({ atom, span }));
    });
    if (found.length === 0) return null;
    const first = found[0] as { atom: string; span: Span };
    return {
        cls: 'leak',
        rules: rulesOf(found.map((item) => item.span)),
        detail: spanText(input, first.atom, first.span),
    };
}

/** Units of a placeholder suffix that are the text it redacts: a run this long is a copy of the secret. */
const SUFFIX_RUN = 2;

function unitRuns(text: string): string[] {
    const runs: string[] = [];
    for (let at = 0; at + SUFFIX_RUN <= text.length; at++) runs.push(text.slice(at, at + SUFFIX_RUN));
    return runs;
}

/** A span of the candidate whose placeholder suffix repeats text of its own range that the placeholders of
 *  the last release did not carry on that atom: the placeholder shows a part of the secret. */
function suffixLeak(input: unknown, before: Coverage, after: Coverage): Finding | null {
    for (const [atom, spans] of after) {
        const carried = (before.get(atom) ?? []).map((span) => suffixOf(span.label)).join('\n');
        const text = atomText(input, atom);
        for (const span of spans) {
            const range = text.slice(span.start, span.end);
            const shown = unitRuns(suffixOf(span.label)).find((run) => range.includes(run));
            if (shown === undefined || carried.includes(shown)) continue;
            return { cls: 'leak', rules: [ruleOf(span.label)], detail: `${span.label} shows ${clip(shown)}` };
        }
    }
    return null;
}

/** What changed between the last release and the candidate over one input, or null when nothing did. */
export function classify(input: unknown, baseline: unknown, candidate: unknown): Finding | null {
    if (JSON.stringify(baseline) === JSON.stringify(candidate)) return null;
    const before = alignValue(input, baseline);
    const after = alignValue(input, candidate);
    if (before === null || after === null) {
        const which = before === null ? 'the last release' : 'the candidate';
        const detail = `the output of ${which} does not align with the input`;
        return { cls: 'unaligned', rules: [], detail };
    }
    const syntax = typeof input === 'string' ? syntaxOf(input) : null;
    const seen = cutCoverage(before, syntax);
    const leak = suffixLeak(input, before, after) ?? lostAcross(seen, after, input, syntax);
    if (leak !== null) return leak;
    const wider = lostAcross(after, before, input);
    if (wider !== null) return { ...wider, cls: 'widened' };
    const labels = (coverage: Coverage, atom: string): string => {
        const spans = coverage.get(atom);
        return labelsKey(syntax !== null && atom === TEXT_ATOM ? valueSpans(spans, syntax) : spans);
    };
    const moved = atomsOf(seen, after).filter((atom) => labels(seen, atom) !== labels(after, atom));
    // The ranges and labels fix an output, apart from the quotes around a placeholder and the syntax of a
    // JSON document: equal ranges and labels are the same redaction.
    if (moved.length === 0) return null;
    const spans = moved.flatMap((atom) => after.get(atom) ?? []);
    const first = moved[0] as string;
    const detail = spanText(input, first, (after.get(first) ?? [])[0] as Span);
    return { cls: 'relabelled', rules: rulesOf(spans), detail };
}

/** A must-stay input that the candidate changed. */
export function stayFinding(input: unknown, candidate: unknown): Finding | null {
    if (JSON.stringify(input) === JSON.stringify(candidate)) return null;
    const after = alignValue(input, candidate);
    if (after === null) {
        return { cls: 'must-stay', rules: [], detail: 'the output does not align with the input' };
    }
    const first = [...after.entries()][0];
    const spans = [...after.values()].flat();
    const detail = first === undefined ? '' : spanText(input, first[0], first[1][0] as Span);
    return { cls: 'must-stay', rules: rulesOf(spans), detail };
}

/** `*` matches any run of units, everything else is literal. */
export function matchesCase(pattern: string, id: string): boolean {
    const escaped = pattern.split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'));
    return new RegExp(`^${escaped.join('.*')}$`, 's').test(id);
}

/** A finding that fails the run unless approved: every leak, must-stay and unaligned, and in compat mode
 *  (with or without `pii`) also every widened and relabelled output. Strict changes of the second kind are
 *  only reported. */
export function failsUnapproved(run: RunFinding): boolean {
    const { cls } = run.finding;
    if (cls === 'leak' || cls === 'must-stay' || cls === 'unaligned') return true;
    return run.mode === 'compat';
}

function approvalsFor(run: RunFinding, approvals: Approval[]): Approval[] {
    return approvals.filter(
        (entry) =>
            entry.class === run.finding.cls && entry.mode === run.mode && matchesCase(entry.case, run.id),
    );
}

const RELEASE_TAG = /^v(\d+)\.(\d+)\.(\d+)$/;

/** The numbers of a `vX.Y.Z` release tag, or undefined for any other name. */
function releaseParts(name: string): number[] | undefined {
    return RELEASE_TAG.exec(name)?.slice(1).map(Number);
}

export function isReleaseTag(name: string): boolean {
    return releaseParts(name) !== undefined;
}

/** Positive when release tag `a` is newer than `b`, negative when older, 0 when equal. */
export function compareReleases(a: string, b: string): number {
    const left = releaseParts(a) as number[];
    const right = releaseParts(b) as number[];
    const at = left.findIndex((part, i) => part !== right[i]);
    return at === -1 ? 0 : (left[at] as number) - (right[at] as number);
}

/** Whether the approvals of `unreleased.json` (made against release `approved`) apply to a run against
 *  `baseline`: only against that very release. A newer release means the file is to be emptied. */
export type ApprovalScope = 'apply' | 'newer-baseline' | 'other';

export function approvalScope(approved: string, baseline: string): ApprovalScope {
    if (approved === baseline) return 'apply';
    const newer = isReleaseTag(baseline) && compareReleases(baseline, approved) > 0;
    return newer ? 'newer-baseline' : 'other';
}

/** The vector case a case id belongs to: a matrix id (`matrix:FILE:CASE:WRAPPER:MODE`) without its wrapper
 *  and mode, any other id as it is. */
export function vectorCaseOf(id: string): string {
    if (!id.startsWith('matrix:')) return id;
    return id.split(':').slice(0, -2).join(':');
}

/** A `leak` approval with a `*` may stand for the runs of one vector case only (one vector file, one full
 *  case name). One line for each that matches the runs of two or more, naming them. */
export function broadLeakApprovals(approvals: Approval[], ids: string[]): string[] {
    const problems: string[] = [];
    for (const entry of approvals) {
        if (entry.class !== 'leak' || !entry.case.includes('*')) continue;
        const cases = new Set(ids.filter((id) => matchesCase(entry.case, id)).map(vectorCaseOf));
        if (cases.size < 2) continue;
        const named = [...cases].join('; ');
        problems.push(`leak approval ${entry.case} matches ${cases.size} vector cases: ${named}`);
    }
    return problems;
}

export type Judgement = { failing: RunFinding[]; approved: RunFinding[]; stale: Approval[] };

export function judge(runs: RunFinding[], approvals: Approval[]): Judgement {
    const approved: RunFinding[] = [];
    const failing: RunFinding[] = [];
    const used = new Set<Approval>();
    for (const run of runs) {
        const entries = approvalsFor(run, approvals);
        for (const entry of entries) used.add(entry);
        if (!failsUnapproved(run)) continue;
        if (entries.length === 0) failing.push(run);
        else approved.push(run);
    }
    return { failing, approved, stale: approvals.filter((entry) => !used.has(entry)) };
}
