/** The data files of the release gate (spec/gaps.json, spec/changes/unreleased.json), read and checked
 *  against their JSON Schema in spec/schema. */
import Ajv from 'ajv';
import { readFileSync } from 'node:fs';

/** The parsed file, or an Error that lists every schema violation. */
export function readChecked<T>(path: string, schemaPath: string): T {
    const read = (file: string): unknown => JSON.parse(readFileSync(file, 'utf8'));
    const validate = new Ajv({ allErrors: true, strict: false }).compile(read(schemaPath) as object);
    const data = read(path);
    if (validate(data)) return data as T;
    const problems = (validate.errors ?? []).map((error) => `${error.instancePath}: ${error.message}`);
    throw new Error(`${path} does not match ${schemaPath}:\n  ${problems.join('\n  ')}`);
}
