/** Closing quote of a value that opened at `from`, or -1. `layers` is the number of
 * escape backslashes before the opening quote (escaped JSON). */
export function closingQuote(text: string, from: number, quote: string, layers: number, limit: number): number {
    for (let i = from; i < limit; i++) {
        if (text[i] !== quote) continue;
        let run = 0;
        while (i - run - 1 >= from && text[i - run - 1] === '\\') run += 1;
        const closes = layers === 0 ? run % 2 === 0 : run === layers;
        if (closes) return i - run;
    }
    return -1;
}
