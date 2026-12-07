/**
 * The units of a text that is a whole JSON document, told apart: the structure (braces, brackets, commas,
 * colons, white space and the two quotes that delimit a string) and the value text (the units of a string,
 * a number, `true`, `false` or `null`). The release gate reads a redacted range over structure as no leak:
 * the redaction of a JSON document may not hide its syntax, and an output that did is no valid JSON.
 */

export type Syntax = {
    /** 1 for a unit of the structure, 0 for a unit of a value. */
    structure: Uint8Array;
    /** For a unit of a token (a string with its quotes, a number, `true`, `false`, `null`): the index where
     *  its value text ends, that is the closing quote of a string or the end of a number or literal. For
     *  a unit between tokens: -1. */
    tokenEnd: Int32Array;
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
    syntax.tokenEnd.fill(at, open, at + 1);
    return at + 1;
}

/** The end of the number or literal that starts at `start` (the index after its last unit). */
function markLiteral(syntax: Syntax, text: string, start: number): number {
    let at = start;
    while (at < text.length && !STRUCTURE_UNITS.has(text[at] as string) && text[at] !== '"') at += 1;
    syntax.tokenEnd.fill(at, start, at);
    return at;
}

/** The syntax of `text`, or null when `text` is not a whole valid JSON document. */
export function syntaxOf(text: string): Syntax | null {
    if (!isJsonDocument(text)) return null;
    const syntax: Syntax = {
        structure: new Uint8Array(text.length),
        tokenEnd: new Int32Array(text.length).fill(-1),
        backslashes: new Set(),
    };
    let at = 0;
    while (at < text.length) {
        const unit = text[at] as string;
        if (unit === '"') at = markString(syntax, text, at);
        else if (STRUCTURE_UNITS.has(unit)) syntax.structure[at++] = 1;
        else at = markLiteral(syntax, text, at);
    }
    return syntax;
}
