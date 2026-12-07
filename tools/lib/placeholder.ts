/**
 * The placeholder grammar of SPEC section 7, read from the spec data (`patterns.placeholder`): the one
 * pattern the release gate splits outputs with. Splitting an output by it gives the literal segments and the
 * placeholders; `ruleOf` names the rule a placeholder stands for.
 */
import { resolve } from 'node:path';
import { expand, readSpecDir } from './spec-patterns.ts';

const SPEC_DIR = resolve(import.meta.dir, '..', '..', 'spec');
const NUMBERED = /#\d+$/;

let cached: { global: RegExp; whole: RegExp } | undefined;

function patterns(): { global: RegExp; whole: RegExp } {
    if (cached !== undefined) return cached;
    const spec = readSpecDir(SPEC_DIR);
    const source = expand(spec.rules.patterns.placeholder as string, spec);
    cached = { global: new RegExp(source, 'g'), whole: new RegExp(`^(?:${source})$`) };
    return cached;
}

export type Split = { literals: string[]; placeholders: string[] };

/** `text` split by every non-overlapping placeholder, left to right: one more literal than placeholders. */
export function splitPlaceholders(text: string): Split {
    const literals: string[] = [];
    const placeholders: string[] = [];
    let from = 0;
    for (const match of text.matchAll(patterns().global)) {
        const start = match.index ?? 0;
        literals.push(text.slice(from, start));
        placeholders.push(match[0]);
        from = start + match[0].length;
    }
    literals.push(text.slice(from));
    return { literals, placeholders };
}

/** True when the whole text is exactly one placeholder (JS `$` takes no final line terminator, SPEC 7). */
export function isWholePlaceholder(text: string): boolean {
    return patterns().whole.test(text);
}

/** The rule id of a placeholder (`[REDACTED:npm#2:x]` gives `npm`), `(bare)` for `[REDACTED]`. */
export function ruleOf(placeholder: string): string {
    const inner = placeholder.slice('[REDACTED'.length, -1);
    if (inner === '') return '(bare)';
    const rule = inner.slice(1).split(':')[0] as string;
    return rule.replace(NUMBERED, '');
}

/** The suffix of a placeholder (`[REDACTED:rule:x]` gives `x`): text that the grammar leaves free, `''` when
 *  there is none. */
export function suffixOf(placeholder: string): string {
    const inner = placeholder.slice('[REDACTED'.length, -1);
    const colon = inner.indexOf(':', 1);
    return colon === -1 ? '' : inner.slice(colon + 1);
}
