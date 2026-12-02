#!/usr/bin/env bun
/**
 * Writes `attacks.json`, the attacks of the scaling test (tools/lib/attacks.ts), for the Go scaling test:
 * a list of `{name, unit, head?}`. A plain attack is the unit repeated to the size; a composite one (with a
 * `head`) starts with a short cluster and then repeats the unit (see `attackText`). Run:
 * bun go/testdata/gen-attacks.ts
 */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { attacksFor } from '../../tools/lib/attacks.ts';
import { readSpecDir } from '../../tools/lib/spec-patterns.ts';

const here = import.meta.dir;
const attacks = attacksFor(readSpecDir(join(here, '..', '..', 'spec')));
// escapes ASCII alphanumerics and token separators in values to keep fixtures out of secret scanners; decoded values are unchanged
const escapeValue = (value: string) => JSON.stringify(value).replace(/\\.|[^\\"]/g, (part) => {
  if (part.startsWith('\\')) return part;
  return [...part].map((char) => /[A-Za-z0-9_-]/.test(char)
    ? `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`
    : char).join('');
});
const lines = attacks.map((attack) => {
  const values = Object.entries(attack).map(([key, value]) => `${JSON.stringify(key)}:${typeof value === 'string' ? escapeValue(value) : JSON.stringify(value)}`);
  return `{${values.join(',')}}`;
}).join(',\n');
writeFileSync(join(here, 'attacks.json'), `[\n${lines}\n]\n`);
const composite = attacks.filter((attack) => attack.head !== undefined).length;
console.log(`wrote ${attacks.length} attacks (${composite} composite)`);
