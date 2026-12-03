import { expect, spyOn, test } from 'bun:test';
import { redactText } from './redact-text.js';
import { redactTextSync } from './sync.js';

const WORDS = ['pipe', 'ability', 'frown'];
const MODES = ['compat', 'strict'] as const;
const SEPARATORS = [' ', '\t', ', ', ',, ; ', '; '];
const WRAP = [['', ''], ["'", "'"], ['"', '"'], ['[', ']'], ['["', '"]']] as const;
const FIELDS = [' hour: ok', ',, "hour maid": "keep"', '; "hour-of-day" := ok'];

test('mnemonic detection and splicing share one whole-JSON scan per input', async () => {
    const source = '{"seed":[" true hour maid "],"password":123456}';
    const output = '{"seed":[" [REDACTED:mnemonic] "],"password":"[REDACTED:generic-keyword]"}';
    const parse = spyOn(JSON, 'parse');
    try {
        for (const mode of MODES) {
            for (const redact of [redactTextSync, redactText]) {
                parse.mockClear();
                expect((await redact(source, { mode })).text).toBe(output);
                expect(parse.mock.calls.filter(([input]) => input === source)).toHaveLength(1);
            }
        }
    } finally {
        parse.mockRestore();
    }
});

test('labelled lists mask every word without consuming a following key', () => {
    for (const mode of MODES) for (const separator of SEPARATORS) {
        for (const first of WRAP) for (const second of WRAP) for (const third of WRAP) {
            const wrappers = [first, second, third];
            for (const field of FIELDS) {
                const list = wrappers.map(([open, close], i) => `${open}${WORDS[i]}${close}`).join(separator);
                const input = `seed: ${list}${field}`;
                const { text } = redactTextSync(input, { mode });
                expect(text.endsWith(field), input).toBe(true);
                for (const word of WORDS) expect(text.includes(word), input).toBe(false);
            }
        }
    }
});

test('ordinary first words and sentence endings preserve the following bytes', () => {
    for (const mode of MODES) for (const field of FIELDS) {
        for (const first of ['zzz', 'nonword', 'https://example.test', "O'Brien family backup"]) {
            expect(redactTextSync(`mnemonic: ${first}${field}`, { mode }).text).toBe(`mnemonic: [REDACTED:mnemonic]${field}`);
        }
        for (const separator of SEPARATORS) for (const punctuation of ['.', '!', '?', ')', '…']) {
            expect(redactTextSync(`seed: ${WORDS.join(separator)}${punctuation}${field}`, { mode }).text)
                .toBe(`seed: [REDACTED:mnemonic]${punctuation}${field}`);
        }
    }
});

test('apostrophes after token characters never open an enclosing string', () => {
    for (const mode of MODES) for (const prefix of ["René's", "users'", "user2'", "name_'", "don't log"]) {
        for (const list of ["'pipe' 'hour' 'maid'", "'pipe, hour, maid, ability, able, about, above, absent, absorb, abstract, absurd, frown'"]) {
            const note = `${prefix} seed: ${list}`;
            const maskedList = list.includes("' '")
                ? "'[REDACTED:mnemonic]' '[REDACTED:mnemonic]' '[REDACTED:mnemonic]'" : "'[REDACTED:mnemonic]'";
            const masked = `${prefix} seed: ${maskedList}`;
            expect(redactTextSync(note, { mode }).text).toBe(masked);
            const result = redactTextSync(JSON.stringify({ note, hour: 42 }), { mode }).text;
            expect(result).toBe(JSON.stringify({ note: masked, hour: 42 }));
            expect(JSON.parse(result).hour).toBe(42);
        }
    }
});

test('a complete following field path is preserved byte for byte', () => {
    for (const mode of MODES) for (const key of ['address[city]', '[hour]', 'address["zip code"][day]',
        'address[city].hour', 'address[city]."town name"', 'address[city[name]]', 'address["zip\\\"code"]',
        'address.city', 'hour-of-day', '"hour maid"', "'hour-of-day'", '["hour"]']) {
        for (const op of ['=', ' : ', ' := ']) {
            const field = `, ${key}${op}Paris`;
            expect(redactTextSync(`mnemonic: pipe, [maid]${field}`, { mode }).text).toBe(`mnemonic: [REDACTED:mnemonic], [[REDACTED:mnemonic]]${field}`);
        }
    }
});

test('a label after U+2028 preserves sibling keys, including in serialized notes', () => {
    for (const mode of MODES) for (const value of ['zzz', 'pipe, hour, maid']) {
        const note = `before\u2028mnemonic: ${value}`;
        const masked = 'before\u2028mnemonic: [REDACTED:mnemonic]';
        for (const key of ['hour', 'hour maid', 'address[city]', 'hour.of-day', 'a"b']) {
            const input = JSON.stringify({ note, [key]: 42 });
            const expected = JSON.stringify({ note: masked, [key]: 42 });
            const result = redactTextSync(input, { mode }).text;
            expect(result).toBe(expected);
            expect(JSON.parse(result)[key]).toBe(42);
            expect(redactTextSync(`payload='${input}'`, { mode }).text).toBe(`payload='${expected}'`);
            const nested = redactTextSync(JSON.stringify(input), { mode }).text;
            expect(JSON.parse(JSON.parse(nested))[key]).toBe(42);
            expect(nested).toBe(JSON.stringify(expected));
        }
        for (const quote of ["'", '"', '\\"']) {
            const field = `, ${quote}hour maid${quote}: ok`;
            expect(redactTextSync(`note=${quote}${note}${quote}${field}`, { mode }).text)
                .toBe(`note=${quote}${masked}${quote}${field}`);
        }
    }
});

test('nested JSON preserves literal apostrophes and a trailing escaped backslash', () => {
    for (const mode of MODES) for (const prefix of ["don't discard: ", 'say "hello": ']) {
        let input = JSON.stringify({ note: `${prefix}mnemonic: zzz\\`, hour: 42 });
        let expected = input.replace('zzz', '[REDACTED:mnemonic]');
        for (let layer = 0; layer < 3; layer++) {
            expect(redactTextSync(input, { mode }).text).toBe(expected);
            input = JSON.stringify(input);
            expected = JSON.stringify(expected);
        }
    }
});

test('raw JSON booleans are not mnemonic string items', () => {
    for (const mode of MODES) {
        const input = '{"seed": ["pipe", "ability", "frown", true], "hour maid":"keep"}';
        const { text } = redactTextSync(input, { mode });
        expect(JSON.parse(text).seed).toEqual(['[REDACTED:mnemonic]', '[REDACTED:mnemonic]', '[REDACTED:mnemonic]', true]);
        expect(text.endsWith(', "hour maid":"keep"}')).toBe(true);
    }
});

test('quoted lists and string arrays keep raw JSON parseable and preserve the next field verbatim', () => {
    for (const mode of MODES) for (const key of ['hour maid', 'hour-of-day', 'hour "maid"']) {
        for (const inputValue of [JSON.stringify(WORDS), JSON.stringify([WORDS.join(', ')]),
            ...[...SEPARATORS, '\n', '\r'].map((gap) => JSON.stringify(`${WORDS.join(gap)},'`))]) {
            const field = `, ${JSON.stringify(key)} : "keep"}`;
            const input = `{"seed": ${inputValue}${field}`;
            const { text } = redactTextSync(input, { mode });
            expect(text.endsWith(field), input).toBe(true);
            expect(JSON.parse(text)[key], input).toBe('keep');
            for (const word of WORDS) expect(text.includes(word), input).toBe(false);
        }
    }
});

test('labels inside serialized array items leave following values intact', () => {
    for (const mode of MODES) for (const value of ['pipe, hour, maid', 'pipe, hour, maid ', "'pipe', 'hour', 'maid' "]) {
        const suffix = ', true, "keep"]';
        const input = `[${JSON.stringify(`mnemonic: ${value}`)}${suffix}`;
        const { text } = redactTextSync(input, { mode });
        expect(text.endsWith(suffix), input).toBe(true);
        const [masked, bool, next] = JSON.parse(text);
        expect([bool, next]).toEqual([true, 'keep']);
        for (const word of ['pipe', 'hour', 'maid']) expect(masked.includes(word), input).toBe(false);
    }
});

test('captured JSON closing quotes never turn surrounding separators into a keyed value', () => {
    for (const mode of MODES) for (const suffix of [', true]', ', true, "keep"]', ', [true], "keep"]', ', ""]']) {
        const input = `["mnemonic:"${suffix}`;
        expect(redactTextSync(input, { mode }).text).toBe(input);
    }
});

test('adjacent bracket lists scale linearly without a following assignment', () => {
    const scan = (count: number) => {
        const input = `mnemonic: ${'[alpha]'.repeat(count)}`;
        const start = performance.now();
        const result = redactTextSync(input);
        const elapsed = performance.now() - start;
        expect(result.text).toBe(`mnemonic: ${'[[REDACTED:mnemonic]]'.repeat(count)}`);
        return elapsed;
    };
    scan(200);
    const small = Math.min(scan(500), scan(500), scan(500));
    const large = Math.min(scan(2500), scan(2500), scan(2500));
    expect(large).toBeLessThan(12 * Math.max(small, 1));
});
