/** Closing quote of a value that opened at `from`, or -1. `layers` is the number of
 * escape backslashes before the opening quote (escaped JSON). With `doubled` a quote that is immediately
 * followed by the same quote (SQL `'it''s'`, CSV `"a""b"`) is part of the value when no backslash comes
 * before it and the value is not escaped (`layers == 0`). */
export function closingQuote(
    text: string,
    from: number,
    quote: string,
    layers: number,
    limit: number,
    doubled = false,
): number {
    for (let i = from; i < limit; i++) {
        if (text[i] !== quote) continue;
        let run = 0;
        while (i - run - 1 >= from && text[i - run - 1] === '\\') run += 1;
        const closes = layers === 0 ? run % 2 === 0 : run === layers;
        if (!closes) continue;
        if (doubled && layers === 0 && run === 0 && text[i + 1] === quote) {
            i += 1;
            continue;
        }
        return i - run;
    }
    return -1;
}
