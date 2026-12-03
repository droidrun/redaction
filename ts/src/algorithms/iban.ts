import { compile, type Range } from '../portable.js';
import { ALGORITHMS_SPEC, type Rule } from '../spec.js';

type IbanRule = Rule & { pattern: string };
export type IbanShape = { range: Range; valid: boolean };

const ALNUM = /[A-Za-z0-9]/;
const WORD = /[A-Za-z0-9_]/;

export function prepareIban(rule: IbanRule): (text: string) => IbanShape[] {
    const lead = compile(rule.pattern, 'g');
    const lengths = ALGORITHMS_SPEC.ibanLengths;
    return (text) => {
        const shaped: IbanShape[] = [];
        lead.lastIndex = 0;
        for (let match = lead.exec(text); match !== null; match = lead.exec(text)) {
            const start = match.index;
            const before = text[start - 1];
            if (before === '-' || before === '.') continue;
            let end = lead.lastIndex;
            let compact = match[0].toUpperCase();
            const length = lengths[compact.slice(0, 2)];
            if (length === undefined) continue;
            const separator = text[end] === ' ' || text[end] === '-' ? text[end] : undefined;
            while (compact.length < length) {
                if (separator !== undefined && compact.length % 4 === 0) {
                    if (text[end] !== separator) break;
                    end += 1;
                }
                const unit = text[end];
                if (unit === undefined || !ALNUM.test(unit)) break;
                compact += unit.toUpperCase();
                end += 1;
            }
            if (compact.length !== length || WORD.test(text[end] ?? '')) continue;
            const check = Number(compact.slice(2, 4));
            let remainder = 0;
            for (const unit of compact.slice(4) + compact.slice(0, 4)) {
                const digit = unit.charCodeAt(0);
                remainder = digit >= 65
                    ? (100 * remainder + digit - 55) % 97
                    : (10 * remainder + digit - 48) % 97;
            }
            const valid = check >= 2 && check <= 98 && remainder === 1;
            shaped.push({ range: [start, end], valid });
        }
        return shaped;
    };
}
