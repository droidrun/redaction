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

/** Why a check failed. A failure of the fail-closed path (the error placeholder) is never a known gap. */
export type CheckFailure = { reason: string; gappable: boolean };

function jsonProblem(output: unknown): CheckFailure | null {
    if (typeof output !== 'string') return { reason: 'the output is not text', gappable: true };
    if (output.includes(ERROR_PLACEHOLDER)) {
        return { reason: `the output has ${ERROR_PLACEHOLDER}`, gappable: false };
    }
    try {
        JSON.parse(output);
        return null;
    } catch {
        return { reason: 'the output is not valid JSON', gappable: true };
    }
}

/** The failure of a check, or null when it holds. */
export function runCheck(check: Check, input: unknown, output: unknown): CheckFailure | null {
    if (check.kind === 'stay') {
        const same = JSON.stringify(input) === JSON.stringify(output);
        return same ? null : { reason: `changed to ${clip(JSON.stringify(output))}`, gappable: true };
    }
    if (check.kind === 'json') {
        const problem = jsonProblem(output);
        if (problem !== null) return problem;
    }
    const secret = visibleSecret(output, check.secrets);
    return secret === undefined ? null : { reason: `visible: ${clip(secret)}`, gappable: true };
}
