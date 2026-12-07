/**
 * The absolute checks of the release gate on the candidate's output of one case: the input stays, the secret
 * segments are gone, or the output of a JSON document is still valid JSON without an error placeholder.
 */
import { clip } from './release-diff.ts';

export const ERROR_PLACEHOLDER = '[REDACTED:error]';

export type Check =
    | { kind: 'stay' }
    | { kind: 'absent'; secrets: string[] }
    | { kind: 'json'; secrets: string[] };

/** The strings of a JSON value, keys and string leaves, one per line. */
export function leafText(value: unknown): string {
    if (typeof value === 'string') return value;
    if (Array.isArray(value)) return value.map(leafText).join('\n');
    if (typeof value === 'object' && value !== null) {
        return Object.entries(value)
            .map(([key, item]) => `${key}\n${leafText(item)}`)
            .join('\n');
    }
    return String(value);
}

function visibleSecret(output: unknown, secrets: string[]): string | undefined {
    const text = leafText(output);
    return secrets.find((secret) => text.includes(secret));
}

/** What a failed check found: a secret in the output, an output that is no JSON, or a changed must-stay
 *  input. The fail-closed path (the error placeholder) is a kind of its own and never a known gap. */
export const GAP_KINDS = ['secret-visible', 'invalid-json', 'changed-must-stay'] as const;
export type GapKind = (typeof GAP_KINDS)[number];
export type FailureKind = GapKind | 'error-placeholder';

export type CheckFailure = { kind: FailureKind; reason: string };

/** Only a failure that is not the fail-closed path can be a known gap. */
export function isGappable(failure: { kind: FailureKind }): failure is { kind: GapKind } {
    return failure.kind !== 'error-placeholder';
}

function jsonProblem(output: unknown): CheckFailure | null {
    if (typeof output !== 'string') return { kind: 'invalid-json', reason: 'the output is not text' };
    if (output.includes(ERROR_PLACEHOLDER)) {
        return { kind: 'error-placeholder', reason: `the output has ${ERROR_PLACEHOLDER}` };
    }
    try {
        JSON.parse(output);
        return null;
    } catch {
        return { kind: 'invalid-json', reason: 'the output is not valid JSON' };
    }
}

/** The failure of a check, or null when it holds. */
export function runCheck(check: Check, input: unknown, output: unknown): CheckFailure | null {
    if (check.kind === 'stay') {
        const same = JSON.stringify(input) === JSON.stringify(output);
        if (same) return null;
        return { kind: 'changed-must-stay', reason: `changed to ${clip(JSON.stringify(output))}` };
    }
    if (check.kind === 'json') {
        const problem = jsonProblem(output);
        if (problem !== null) return problem;
    }
    const secret = visibleSecret(output, check.secrets);
    return secret === undefined ? null : { kind: 'secret-visible', reason: `visible: ${clip(secret)}` };
}
