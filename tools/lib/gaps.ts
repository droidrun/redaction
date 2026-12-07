/**
 * spec/gaps.json: every currently known miss of the matrix and the JSON property, each tied to a bullet of
 * SPEC section 15 "Known detection gaps". The check runs both ways: a failure that no entry covers fails the
 * run, and an entry that no failure matches any more fails it too (the gap is closed: delete the entry).
 */
import type { Mode } from '../diff/protocol.ts';
import { isGappable, type FailureKind, type GapKind } from './checks.ts';
import { matchesCase } from './release-diff.ts';

export type GapCheck = 'matrix' | 'json-property';
/** `pii` stands for the runs with the `pii` option, of either mode; `compat` and `strict` for the others. */
export type GapMode = Mode | 'pii';
export type Gap = {
    id: string;
    check: GapCheck;
    match: string;
    modes: GapMode[];
    kinds: GapKind[];
    section15: string;
    note: string;
};
/** One failed absolute check of the candidate: the case, the tier and mode it ran in, and why. */
export type Failure = {
    id: string;
    check: GapCheck;
    tier: string;
    mode: Mode;
    pii: boolean;
    kind: FailureKind;
    reason: string;
};

export function gapModeOf(failure: Pick<Failure, 'mode' | 'pii'>): GapMode {
    return failure.pii ? 'pii' : failure.mode;
}

/** The `section15` value of a gap whose bullet this change adds to the spec. */
export const NEW_GAP = 'NEW';
const GAPS_HEADING = '### Known detection gaps';

/** Which check a case id belongs to, from its prefix. */
export function checkOf(id: string): GapCheck | undefined {
    if (id.startsWith('matrix:')) return 'matrix';
    if (id.startsWith('json-property:')) return 'json-property';
    return undefined;
}

export type GapJudgement = {
    known: Map<Gap, Failure[]>;
    unknown: Failure[];
    /** Entries that no failure matches. */
    closed: Gap[];
};

/** An entry covers a failure of its check whose id, mode and kind it names. The error placeholder of the
 *  fail-closed path is covered by no entry. */
function covers(gap: Gap, failure: Failure): boolean {
    if (!isGappable(failure) || gap.check !== failure.check) return false;
    const named = gap.modes.includes(gapModeOf(failure)) && gap.kinds.includes(failure.kind);
    return named && matchesCase(gap.match, failure.id);
}

/** A failure belongs to every entry that matches it; it is unknown when none does. */
export function judgeGaps(failures: Failure[], gaps: Gap[]): GapJudgement {
    const known = new Map<Gap, Failure[]>(gaps.map((gap) => [gap, []]));
    const unknown: Failure[] = [];
    for (const failure of failures) {
        const entries = gaps.filter((gap) => covers(gap, failure));
        if (entries.length === 0) unknown.push(failure);
        for (const gap of entries) (known.get(gap) as Failure[]).push(failure);
    }
    const closed = gaps.filter((gap) => (known.get(gap) as Failure[]).length === 0);
    return { known, unknown, closed };
}

/** The bullet titles of SPEC section 15 "Known detection gaps": the bold text that opens each bullet. */
export function gapTitles(spec: string): string[] {
    const start = spec.indexOf(GAPS_HEADING);
    if (start === -1) return [];
    const rest = spec.slice(start + GAPS_HEADING.length);
    const end = rest.search(/^#{1,3} /m);
    const section = end === -1 ? rest : rest.slice(0, end);
    return [...section.matchAll(/^- \*\*([^*]+)\*\*/gm)].map((match) => (match[1] as string).trim());
}

/** Duplicate ids, and entries whose `section15` is neither the exact title of a bullet nor NEW with a note
 *  that starts with the title of the bullet this change added. */
export function gapProblems(gaps: Gap[], titles: string[]): string[] {
    const problems: string[] = [];
    const ids = new Set<string>();
    for (const gap of gaps) {
        if (ids.has(gap.id)) problems.push(`gap ${gap.id}: duplicate id`);
        ids.add(gap.id);
        if (gap.section15 === NEW_GAP) {
            const named = titles.some((title) => gap.note.startsWith(title));
            const hint = 'a NEW gap has the title of its SPEC section 15 bullet at the start of its note';
            if (!named) problems.push(`gap ${gap.id}: ${hint}`);
        } else if (!titles.includes(gap.section15)) {
            problems.push(`gap ${gap.id}: section15 "${gap.section15}" is not a bullet of SPEC section 15`);
        }
    }
    return problems;
}
