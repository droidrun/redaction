type JsonToken = { start: number; end: number; kind: 'string' | 'boolean' | 'scalar' };
type JsonTokens = { tokens: readonly JsonToken[]; splitEscapes: ReadonlySet<number> };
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
    const splitEscapes = new Set<number>();
    const token = /"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null/g;
    let match: RegExpExecArray | null;
    while ((match = token.exec(text)) !== null) {
        const start = match.index;
        const value = match[0];
        if (value === '"') token.lastIndex = jsonStringEnd(text, start, splitEscapes) + 1;
        const kind = value === '"' ? 'string' : value === 'true' || value === 'false' ? 'boolean' : 'scalar';
        tokens.push({ start, end: token.lastIndex, kind });
    }
    return { tokens, splitEscapes };
}

/** Closing double quote in an already validated JSON text. */
function jsonStringEnd(text: string, start: number, splitEscapes: Set<number>): number {
    let at = start + 1;
    while (text[at] !== '"') {
        if (text[at] !== '\\') { at++; continue; }
        const end = at + (text[at + 1] === 'u' ? 6 : 2);
        for (let split = at + 1; split < end; split++) splitEscapes.add(split);
        at = end;
    }
    return at;
}
