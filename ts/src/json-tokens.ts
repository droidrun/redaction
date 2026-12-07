export type JsonToken = { start: number; end: number; kind: 'string' | 'boolean' | 'scalar' };
export type JsonTokens = {
    tokens: readonly JsonToken[];
    /** Every unit inside an escape sequence but its first, mapped to where that escape starts. */
    splitEscapes: ReadonlyMap<number, number>;
    /** Each `{` or `[`, mapped to the offset just after its matching bracket. */
    containers: ReadonlyMap<number, number>;
};
export type JsonScan = () => JsonTokens | null;

/** Lazily validate and tokenize once for the detection and splice of this input. */
export function jsonScanFor(text: string): JsonScan {
    let scan: JsonTokens | null | undefined;
    return () => scan === undefined ? (scan = readJsonTokens(text)) : scan;
}

function readJsonTokens(text: string): JsonTokens | null {
    if (!/^[ \t\r\n]*["{[0-9tfn-]/.test(text)) return null;
    try { JSON.parse(text); } catch { return null; }
    const tokens: JsonToken[] = [];
    const splitEscapes = new Map<number, number>();
    const containers = new Map<number, number>();
    const open: number[] = [];
    const token = /"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null|[{}[\]]/g;
    let match: RegExpExecArray | null;
    while ((match = token.exec(text)) !== null) {
        const start = match.index;
        const value = match[0];
        if (value === '{' || value === '[') {
            open.push(start);
            continue;
        }
        if (value === '}' || value === ']') {
            containers.set(open.pop()!, start + 1);
            continue;
        }
        if (value === '"') token.lastIndex = jsonStringEnd(text, start, splitEscapes) + 1;
        const kind = value === '"' ? 'string' : value === 'true' || value === 'false' ? 'boolean' : 'scalar';
        tokens.push({ start, end: token.lastIndex, kind });
    }
    return { tokens, splitEscapes, containers };
}

/** Closing double quote in an already validated JSON text. */
function jsonStringEnd(text: string, start: number, splitEscapes: Map<number, number>): number {
    let at = start + 1;
    while (text[at] !== '"') {
        if (text[at] !== '\\') { at++; continue; }
        const end = at + (text[at + 1] === 'u' ? 6 : 2);
        for (let split = at + 1; split < end; split++) splitEscapes.set(split, at);
        at = end;
    }
    return at;
}

/** Index of the first token that starts at or after `at` (`tokens.length` if none). */
export function firstTokenFrom(tokens: readonly JsonToken[], at: number): number {
    let low = 0;
    let high = tokens.length;
    while (low < high) {
        const middle = (low + high) >> 1;
        if (tokens[middle]!.start < at) low = middle + 1;
        else high = middle;
    }
    return low;
}

const KEY_COLON = /[ \t\r\n]*:[ \t\r\n]*/y;

/** Where the JSON value that owns a label found at `at` ends: the string the label sits in (its content),
 *  or the whole value after the label's own key. */
export function labelValueEnd(text: string, json: JsonTokens, at: number): number {
    const token = json.tokens[firstTokenFrom(json.tokens, at + 1) - 1];
    if (token === undefined || token.kind !== 'string' || at >= token.end) return text.length;
    if (at > token.start) return token.end - 1;
    return keyValueEnd(text, json, token) ?? token.end - 1;
}

/** Where the value of the member whose key is `token` ends, or null if the string is not a key. */
function keyValueEnd(text: string, json: JsonTokens, token: JsonToken): number | null {
    KEY_COLON.lastIndex = token.end;
    if (!KEY_COLON.test(text)) return null;
    const value = KEY_COLON.lastIndex;
    return json.containers.get(value) ?? json.tokens[firstTokenFrom(json.tokens, value)]!.end;
}

/** Where the member that `token` belongs to ends: a key takes its value with it. */
export function memberEnd(text: string, json: JsonTokens, token: JsonToken): number {
    if (token.kind !== 'string') return token.end;
    return keyValueEnd(text, json, token) ?? token.end;
}
