/**
 * regex-rule — rules that are one portable pattern (key formats, URL userinfo,
 * cookie lines) and their post-filters. A rule with `notBefore`/`notAfter` only
 * counts a match whose neighbours are not of those classes; a refused match
 * resumes the search one code unit after its start (exact for the fixed-length
 * patterns that use it). Each `prepare…` compiles once and returns the scanner.
 */
import { charTest, compile, containsTest, foldLower, type Range } from '../portable.js';
import { guardedRunEnd, runClasses } from './guarded-run.js';
import { isIpv6 } from './ipv6.js';
import { isPlaceholderValue } from './placeholder-value.js';
import { wordBefore } from './word-before.js';
import { RULES_SPEC, type Rule } from '../spec.js';

export type Scanner = (text: string) => Range[];

/** A range a pattern found and where the whole match began and ended (the group can be smaller). */
type Candidate = { range: Range; matchStart: number; matchEnd: number };

type Filter = {
    requireClass?: string;
    requireLiteral?: string;
    dropPlaceholder?: boolean;
    ignoreEquals?: string[];
    ignoreStatusWords?: boolean;
    ignoreSuffixes?: string[];
    ignoreAfterWords?: string[];
    ignoreAfterLabels?: string[];
    afterGapClass?: string;
    ignoreBeforeClass?: string;
    ignoreAfterClass?: string;
    check?: string;
    minColons?: number;
    numericEdges?: 'run' | 'code';
    ignoreDate?: boolean;
    trimGroups?: TrimGroups;
};

/** SPEC 4.1 `trimGroups`: what a candidate that fails its `check` is cut down to. */
type TrimGroups = { separatorClass: string; leadClass: string; minDigits: number; maxDigits: number };
type RegexRule = Rule &
    Filter & {
        pattern: string;
        group?: number;
        notBefore?: string;
        notAfter?: string;
    };
type CookieRule = Rule & Filter & { prefix: string; plainChar: string; escapeStop: string };

/** The named checks a `regex` rule may ask for (SPEC 5.8–5.9); an unknown name stops the package at load. */
function prepareCheck(filter: Filter): (value: string) => boolean {
    if (filter.check === undefined) return () => true;
    if (filter.check === 'ipv6') return (value) => isIpv6(value, filter.minColons ?? 0);
    if (filter.check === 'ipv6-zone') return (value) => isIpv6(value.slice(0, value.indexOf('%')), filter.minColons ?? 0);
    if (filter.check === 'otp-alphanumeric') return (value) => !/^[A-Za-z]{2,}[0-9]+$/.test(value) && /[A-Z][A-Z0-9]*[A-Z]/.test(value)
        && /[0-9][A-Z0-9]*[0-9]/.test(value);
    if (filter.check === 'luhn') {
        return (value) => {
            let sum = 0;
            let doubled = false;
            for (let i = value.length - 1; i >= 0; i -= 1) {
                const digit = value.charCodeAt(i) - 48;
                if (digit < 0 || digit > 9) continue;
                const term = doubled ? 2 * digit : digit;
                sum += term > 9 ? term - 9 : term;
                doubled = !doubled;
            }
            return sum % 10 === 0;
        };
    }
    if (filter.check === 'mac') {
        return (value) => {
            const digits = value.replace(/[:.-]/g, '');
            return digits.length === 12 && !/^(?:0+|[fF]+)$/.test(digits);
        };
    }
    throw new Error('unknown check in the spec');
}

/** True when the word before the match is one of the listed words (SPEC 4.1 `ignoreAfterWords`). */
function prepareContext(filter: Filter): (text: string, matchStart: number) => boolean {
    const words = filter.ignoreAfterWords;
    const labels = filter.ignoreAfterLabels;
    if (words === undefined && labels === undefined) return () => false;
    const isGap = filter.afterGapClass === undefined ? () => false : charTest(filter.afterGapClass);
    return (text, matchStart) => {
        if (words?.includes(wordBefore(text, matchStart, isGap))) return true;
        if (labels === undefined) return false;
        let end = matchStart;
        while (end > 0 && matchStart - end < 64 && /[ \t:=#]/.test(text[end - 1]!)) end -= 1;
        return labels.some((label) => {
            const start = end - label.length;
            return start >= 0 && (start === 0 || !/[A-Za-z0-9_]/.test(text[start - 1]!))
                && foldLower(text.slice(start, end)) === label;
        });
    };
}

/** True when the lower-cased candidate ends with one of the listed literals (SPEC 4.1 `ignoreSuffixes`). */
function prepareSuffixes(filter: Filter): (value: string) => boolean {
    const suffixes = filter.ignoreSuffixes;
    if (suffixes === undefined) return () => false;
    return (value) => {
        const lower = foldLower(value);
        return suffixes.some((suffix) => lower.endsWith(suffix));
    };
}

/** True when the unit before the whole match is in `ignoreBeforeClass` or the unit after it is in
 *  `ignoreAfterClass` (SPEC 4.1): the match is a piece of something longer. */
function prepareEdges(filter: Filter): (text: string, matchStart: number, matchEnd: number) => boolean {
    const before = filter.ignoreBeforeClass;
    const after = filter.ignoreAfterClass;
    const blocksBefore = before === undefined ? () => false : charTest(before);
    const blocksAfter = after === undefined ? () => false : charTest(after);
    return (text, matchStart, matchEnd) => {
        if (matchStart > 0 && blocksBefore(text[matchStart - 1] as string)) return true;
        return matchEnd < text.length && blocksAfter(text[matchEnd] as string);
    };
}

/** Do not match the first or last group of a longer numeric identifier, date, time or version. */
function numericFragment(text: string, start: number, end: number, mode: Filter['numericEdges']): boolean {
    if (mode === undefined) return false;
    const before = text[start - 1] ?? '';
    const after = text[end] ?? '';
    const digitBefore = /[0-9]/.test(text[start - 2] ?? '');
    const digitAfter = /[0-9]/.test(text[end + 1] ?? '');
    if (mode === 'run') {
        return /[+.-]/.test(before) || (before === ' ' && digitBefore) || (/[ .-]/.test(after) && digitAfter);
    }
    return (/[-./:]/.test(before) && digitBefore) || (/[-./:]/.test(after) && digitAfter);
}

/** The longest part of a failed candidate, cut at group separators, that has a lead, enough digits and passes
 *  the check (SPEC 4.1 `trimGroups`): the digits in descending order, then the leftmost. */
function prepareTrim(filter: Filter): (text: string, range: Range) => Range | undefined {
    const spec = filter.trimGroups;
    if (spec === undefined) return () => undefined;
    const isSeparator = charTest(spec.separatorClass);
    const isLead = charTest(spec.leadClass);
    const passesCheck = prepareCheck(filter);
    return (text, [start, end]) => {
        const starts = [start];
        const ends: number[] = [];
        const digitsBefore = [0];
        for (let at = start; at < end; at += 1) {
            const separator = isSeparator(text[at] as string);
            digitsBefore.push((digitsBefore[digitsBefore.length - 1] as number) + (separator ? 0 : 1));
            if (!separator) continue;
            ends.push(at);
            starts.push(at + 1);
        }
        ends.push(end);
        let best: Range | undefined;
        let bestDigits = 0;
        for (const from of starts) {
            for (const to of ends) {
                if (to <= from || (from === start && to === end)) continue;
                const digits = (digitsBefore[to - start] as number) - (digitsBefore[from - start] as number);
                if (digits < spec.minDigits || digits > spec.maxDigits || digits <= bestDigits) continue;
                if (!isLead(text[from] as string) || !passesCheck(text.slice(from, to))) continue;
                best = [from, to];
                bestDigits = digits;
            }
        }
        return best;
    };
}

const COMPACT_DATE = /^(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])$/;
const DATE_YEAR = /^(?:19|20)[0-9]{2}$/;
const DATE_TAIL = /^(?:-(?:0[1-9]|1[0-2])-|\/(?:0[1-9]|1[0-2])\/|\.(?:0[1-9]|1[0-2])\.)(?:0[1-9]|[12][0-9]|3[01])/;

function prepareFilter(filter: Filter): (text: string, candidate: Candidate, withCheck?: boolean) => boolean {
    const hasClass = filter.requireClass === undefined ? () => true : containsTest(filter.requireClass);
    const passesCheck = prepareCheck(filter);
    const hasIgnoredSuffix = prepareSuffixes(filter);
    const hasIgnoredContext = prepareContext(filter);
    const isPiece = prepareEdges(filter);
    return (text, { range: [start, end], matchStart, matchEnd }, withCheck = true) => {
        const value = text.slice(start, end);
        if (!hasClass(value)) return false;
        if (filter.requireLiteral !== undefined && !value.includes(filter.requireLiteral)) return false;
        if (filter.ignoreEquals?.includes(value) === true) return false;
        if (filter.ignoreStatusWords === true && RULES_SPEC.statusWords.includes(foldLower(value))) return false;
        if (hasIgnoredSuffix(value)) return false;
        if (hasIgnoredContext(text, matchStart)) return false;
        if (isPiece(text, matchStart, matchEnd)) return false;
        if (numericFragment(text, start, end, filter.numericEdges)) return false;
        if (filter.ignoreDate === true) {
            // The optional in-capture SMS prefix changes the mask, not the date test.
            const code = value.replace(/^[Gg]-/, '');
            if (COMPACT_DATE.test(code) || (DATE_YEAR.test(code) && DATE_TAIL.test(text.slice(end, end + 6)))) {
                return false;
            }
        }
        if (withCheck && !passesCheck(value)) return false;
        return !(filter.dropPlaceholder === true && isPlaceholderValue(text, start, end));
    };
}

function prepareGuarded(rule: RegexRule): (text: string) => Candidate[] {
    const pattern = compile(rule.pattern, 'g');
    const blocksBefore = rule.notBefore === undefined ? () => false : charTest(rule.notBefore);
    const blocksAfter = rule.notAfter === undefined ? () => false : charTest(rule.notAfter);
    return (text) => {
        const found: Candidate[] = [];
        pattern.lastIndex = 0;
        for (let match = pattern.exec(text); match !== null; match = pattern.exec(text)) {
            const start = match.index;
            const end = start + match[0].length;
            const before = start > 0 ? (text[start - 1] as string) : undefined;
            const after = end < text.length ? (text[end] as string) : undefined;
            const blocked =
                (before !== undefined && blocksBefore(before)) || (after !== undefined && blocksAfter(after));
            if (blocked) {
                pattern.lastIndex = start + 1;
                continue;
            }
            found.push({ range: [start, end], matchStart: start, matchEnd: end });
        }
        return found;
    };
}

function prepareGroup(rule: RegexRule): (text: string) => Candidate[] {
    const pattern = compile(rule.pattern, 'gd');
    const group = rule.group ?? 0;
    return (text) => {
        const found: Candidate[] = [];
        for (const match of text.matchAll(pattern)) {
            const range = match.indices?.[group];
            const matchEnd = match.index + match[0].length;
            if (range) found.push({ range: [range[0], range[1]], matchStart: match.index, matchEnd });
        }
        return found;
    };
}

export function prepareRegexRule(rule: RegexRule): Scanner {
    const hasGuard = rule.notBefore !== undefined || rule.notAfter !== undefined;
    const scan = hasGuard ? prepareGuarded(rule) : prepareGroup(rule);
    const passes = prepareFilter(rule);
    if (rule.trimGroups === undefined) {
        return (text) =>
            scan(text)
                .filter((candidate) => passes(text, candidate))
                .map((candidate) => candidate.range);
    }
    const trim = prepareTrim(rule);
    return (text) => {
        const ranges: Range[] = [];
        for (const candidate of scan(text)) {
            if (passes(text, candidate)) ranges.push(candidate.range);
            else if (passes(text, candidate, false)) {
                const part = trim(text, candidate.range);
                if (part !== undefined) ranges.push(part);
            }
        }
        return ranges;
    };
}

/** `Cookie: a=b; c=d` lines: the value runs to the end of the line (or an escaped quote/newline). */
export function prepareCookieLines(rule: CookieRule): Scanner {
    const pattern = compile(rule.prefix, 'g');
    const classes = runClasses(rule);
    const passes = prepareFilter(rule);
    return (text) => {
        const ranges: Range[] = [];
        pattern.lastIndex = 0;
        for (let match = pattern.exec(text); match !== null; match = pattern.exec(text)) {
            const start = match.index + match[0].length;
            const end = guardedRunEnd(text, start, classes);
            if (end === start) {
                pattern.lastIndex = match.index + 1;
                continue;
            }
            pattern.lastIndex = end;
            const candidate = { range: [start, end] as Range, matchStart: match.index, matchEnd: end };
            if (passes(text, candidate)) ranges.push([start, end]);
        }
        return ranges;
    };
}
