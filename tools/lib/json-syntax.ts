/**
 * The units of a text that is a whole JSON document, told apart: the structure (braces, brackets, commas,
 * colons, white space and the two quotes that delimit a string) and the value text (the units of a string,
 * a number, `true`, `false` or `null`). The release gate reads a redacted range over structure as no leak:
 * the redaction of a JSON document may not hide its syntax, and an output that did is no valid JSON.
 */

export type Syntax = {
    /** 1 for a unit of the structure, 0 for a unit of a value. */
    structure: Uint8Array;
    /** The backslash of every escape sequence of a string: syntax, while the escaped character (or the `u`
     *  and its four hex digits) is value text. */
    backslashes: Set<number>;
};

const STRUCTURE_UNITS = new Set(['{', '}', '[', ']', ',', ':', ' ', '\t', '\n', '\r']);
const UNICODE_ESCAPE_UNITS = 6;
const SIMPLE_ESCAPE_UNITS = 2;

export function isJsonDocument(text: string): boolean {
    try {
        JSON.parse(text);
        return true;
    } catch {
        return false;
    }
}

/** True when `text` is a JSON object or array (not a string, a number or a literal). */
export function isJsonContainer(text: string): boolean {
    try {
        const parsed: unknown = JSON.parse(text);
        return typeof parsed === 'object' && parsed !== null;
    } catch {
        return false;
    }
}

/** Marks the backslash of the escape sequence at `lead`; returns the index after the sequence. */
function markEscape(syntax: Syntax, lead: number, text: string): number {
    syntax.backslashes.add(lead);
    return lead + (text[lead + 1] === 'u' ? UNICODE_ESCAPE_UNITS : SIMPLE_ESCAPE_UNITS);
}

/** The end of the string that opens at `open` (the index after its closing quote). */
function markString(syntax: Syntax, text: string, open: number): number {
    syntax.structure[open] = 1;
    let at = open + 1;
    while (text[at] !== '"') at = text[at] === '\\' ? markEscape(syntax, at, text) : at + 1;
    syntax.structure[at] = 1;
    return at + 1;
}

/** The syntax of `text`, or null when `text` is not a whole valid JSON document. */
export function syntaxOf(text: string): Syntax | null {
    if (!isJsonDocument(text)) return null;
    const syntax: Syntax = { structure: new Uint8Array(text.length), backslashes: new Set() };
    let at = 0;
    while (at < text.length) {
        const unit = text[at] as string;
        if (unit === '"') {
            at = markString(syntax, text, at);
            continue;
        }
        if (STRUCTURE_UNITS.has(unit)) syntax.structure[at] = 1;
        at += 1;
    }
    return syntax;
}
