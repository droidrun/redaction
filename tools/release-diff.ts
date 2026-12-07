#!/usr/bin/env bun
/**
 * The release gate: the TypeScript build of the last `v*` release and the candidate (the working tree) answer
 * the same cases, and the run fails on
 *
 *   - a leak: something the last release redacted is visible now;
 *   - a must-stay input (spec/vectors/false-positives.json) that the candidate changes;
 *   - an output change in compat mode (with or without `pii`) that spec/changes/unreleased.json does not
 *     approve (strict changes that only widen or relabel are reported);
 *   - a failure of the context matrix or the JSON property that spec/gaps.json does not list, and a gap
 *     that no longer fails.
 *
 *   bun tools/release-diff.ts [--baseline REF] [--candidate REF] [--seed N] [--show N] [--failures FILE]
 *
 * The baseline is the highest `vX.Y.Z` tag reachable from HEAD unless `--baseline` names a ref. The
 * candidate is `ts/` of the working tree unless `--candidate` names a ref. A ref is built in a temporary
 * detached worktree (`pnpm install --frozen-lockfile && pnpm run build`) that is removed on exit. The case
 * set always comes from this working tree; only the package build changes. Exit 1 on a failing finding, 2
 * on a setup error.
 */
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { allCases, optsFor, vectorFileCases, type DiffCase } from './diff/cases.ts';
import { lines, toLine, type Mode, type Request, type Tier } from './diff/protocol.ts';
import { runCheck } from './lib/checks.ts';
import { checkOf, gapProblems, gapTitles, judgeGaps, type Failure, type Gap } from './lib/gaps.ts';
import { readChecked } from './lib/json-files.ts';
import { propertyCases, DEFAULT_SEED } from './lib/json-property.ts';
import {
    approvalScope,
    broadLeakApprovals,
    classify,
    clip,
    columnOf,
    compareReleases,
    isReleaseTag,
    judge,
    stayFinding,
    type Approval,
    type Column,
    type Finding,
    type FindingClass,
    type RunFinding,
} from './lib/release-diff.ts';
import { loadVectors } from './lib/vectors.ts';

const ROOT = resolve(import.meta.dir, '..');
const SPEC = join(ROOT, 'spec');
const RUNNER = join(ROOT, 'tools', 'diff', 'runner-ts.ts');
const TIERS: Tier[] = ['standard', 'full'];
const COLUMNS: Column[] = ['compat', 'compat+pii', 'strict', 'strict+pii'];
const CLASSES: FindingClass[] = ['leak', 'must-stay', 'widened', 'relabelled', 'unaligned'];
const DEADLINE_MS = 20 * 60 * 1000;
const SEND_CHUNK = 200;

type Variant = { mode: Mode; pii: boolean };
type Run = { id: string; item: DiffCase; tier: Tier; variant: Variant };
type Answer = { outText: string; crashed: boolean };

function fail(message: string): never {
    console.error(`release-diff: ${message}`);
    process.exit(2);
}

function git(args: string[], cwd = ROOT): string {
    const done = spawnSync('git', args, { cwd, encoding: 'utf8' });
    if (done.status !== 0) fail(`git ${args.join(' ')}: ${done.stderr.trim()}`);
    return done.stdout.trim();
}

/** The highest `vX.Y.Z` tag reachable from HEAD. */
function lastRelease(): string {
    const tags = git(['tag', '--merged', 'HEAD', '--list', 'v[0-9]*']).split('\n').filter(isReleaseTag);
    const first = tags.sort((a, b) => compareReleases(b, a))[0];
    if (first === undefined) fail('no v* release tag is reachable from HEAD (fetch the tags)');
    return first;
}

const cleanups: Array<() => void> = [];

function cleanupAll(): void {
    while (cleanups.length > 0) cleanups.pop()?.();
}

process.on('exit', cleanupAll);
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.on(signal, () => {
        cleanupAll();
        process.exit(130);
    });
}

/** A baseline names its own pnpm version (`packageManager`); the gate builds it with the pnpm it runs under,
 *  so that no other pnpm is downloaded. */
const BUILD_ENV = {
    ...process.env,
    CI: 'true',
    COREPACK_ENABLE_PROJECT_SPEC: '0',
    npm_config_manage_package_manager_versions: 'false',
};

function run(command: string, args: string[], cwd: string): void {
    const done = spawnSync(command, args, { cwd, encoding: 'utf8', env: BUILD_ENV });
    if (done.status !== 0) {
        fail(`${command} ${args.join(' ')} failed in ${cwd}:\n${(done.stdout + done.stderr).slice(-1500)}`);
    }
}

/** The built entry module of `ts/` at `ref` (a temporary detached worktree), or of the working tree. */
function buildPackage(ref: string | undefined): string {
    let dir = join(ROOT, 'ts');
    if (ref !== undefined) {
        const work = mkdtempSync(join(tmpdir(), 'release-diff-'));
        const tree = join(work, 'tree');
        cleanups.push(() => {
            spawnSync('git', ['worktree', 'remove', '--force', tree], { cwd: ROOT });
            rmSync(work, { recursive: true, force: true });
        });
        git(['worktree', 'add', '--detach', tree, ref]);
        dir = join(tree, 'ts');
        run('pnpm', ['install', '--frozen-lockfile'], dir);
    }
    run('pnpm', ['run', 'build'], dir);
    return join(dir, 'dist', 'index.js');
}

function variantsOf(item: DiffCase): Variant[] {
    if (item.modes !== undefined) return item.modes.map((mode) => ({ mode, pii: item.opts.pii === true }));
    return [
        { mode: 'compat', pii: false },
        { mode: 'strict', pii: false },
        { mode: 'strict', pii: true },
    ];
}

function runsOf(cases: DiffCase[]): Run[] {
    const runs: Run[] = [];
    for (const item of cases) {
        for (const tier of TIERS) {
            for (const variant of variantsOf(item)) runs.push({ id: `r${runs.length}`, item, tier, variant });
        }
    }
    return runs;
}

function requestOf(entry: Run): Request {
    const { item, tier, variant } = entry;
    const opts = variant.pii ? { ...item.opts, pii: true } : item.opts;
    const sent = optsFor(opts, tier, variant.mode);
    return { id: entry.id, kind: item.kind, tier, mode: variant.mode, opts: sent, input: item.input };
}

/** Starts the runner on `entry`, sends every request and returns the answers by id. */
async function answers(entry: string, runs: Run[]): Promise<Map<string, Answer>> {
    const child = spawn('bun', [RUNNER, entry], { cwd: ROOT, stdio: ['pipe', 'pipe', 'inherit'] });
    const found = new Map<string, Answer>();
    const reading = (async () => {
        for await (const line of lines(child.stdout)) {
            const idEnd = line.indexOf('","out":');
            const outEnd = line.lastIndexOf(',"hits":');
            const outText = line.slice(idEnd + '","out":'.length, outEnd);
            found.set(line.slice('{"id":"'.length, idEnd), {
                outText,
                crashed: !line.endsWith(',"crash":null}'),
            });
        }
    })();
    const closed = new Promise<number | null>((done) => child.on('close', done));
    child.stdin.on('error', () => {});
    for (let i = 0; i < runs.length; i += SEND_CHUNK) {
        const chunk = runs
            .slice(i, i + SEND_CHUNK)
            .map((item) => `${toLine(requestOf(item))}\n`)
            .join('');
        if (!child.stdin.write(chunk)) await new Promise((drained) => child.stdin.once('drain', drained));
    }
    child.stdin.end();
    const code = await closed;
    await reading;
    if (code !== 0) fail(`the runner on ${entry} exited with ${code}`);
    return found;
}

type Tally = Record<Column, Record<FindingClass | 'same', number>>;
type RuleRow = { count: number; examples: string[] };

function emptyTally(): Tally {
    const row = (): Record<FindingClass | 'same', number> => ({
        same: 0,
        leak: 0,
        'must-stay': 0,
        widened: 0,
        relabelled: 0,
        unaligned: 0,
    });
    return { compat: row(), 'compat+pii': row(), strict: row(), 'strict+pii': row() };
}

type Outcome = {
    tally: Tally;
    findings: RunFinding[];
    failures: Failure[];
    rows: Map<string, RuleRow>;
};

function parsed(answer: Answer): unknown {
    return JSON.parse(answer.outText) as unknown;
}

/** What the candidate changed in one run: the change against the last release, and a must-stay input
 *  that it moved. */
function findingsOf(entry: Run, base: Answer, cand: Answer): RunFinding[] {
    const { item, tier } = entry;
    const { mode, pii } = entry.variant;
    const finding = (found: Finding): RunFinding => ({ id: item.id, tier, mode, pii, finding: found });
    if (base.crashed || cand.crashed) {
        if (base.crashed === cand.crashed) return [];
        return [finding({ cls: 'unaligned', rules: [], detail: 'a runner exception in one of the builds' })];
    }
    const found: Array<Finding | null> = [];
    if (base.outText !== cand.outText) found.push(classify(item.input, parsed(base), parsed(cand)));
    const staysPut = item.mustStay === true && checkOf(item.id) === undefined;
    if (staysPut) found.push(stayFinding(item.input, parsed(cand)));
    return found.filter((one): one is Finding => one !== null).map(finding);
}

/** The failure of the absolute check of this run (the matrix or the JSON property), if there is one. */
function failureOf(entry: Run, cand: Answer): Failure | null {
    const { item, tier } = entry;
    const check = item.checks?.[tier];
    const kind = checkOf(item.id);
    if (check === undefined || kind === undefined || cand.crashed) return null;
    const failed = runCheck(check, item.input, parsed(cand));
    if (failed === null) return null;
    const { mode, pii } = entry.variant;
    return { id: item.id, check: kind, tier, mode, pii, ...failed };
}

/** Counts a finding per class, column and rule, with two examples for each. */
function addRows(rows: Map<string, RuleRow>, run: RunFinding): void {
    const column = columnOf(run.mode, run.pii);
    const rules = run.finding.rules.length > 0 ? run.finding.rules : ['(none)'];
    for (const rule of rules) {
        const key = `${run.finding.cls}|${column}|${rule}`;
        const row = rows.get(key) ?? { count: 0, examples: [] };
        row.count += 1;
        if (row.examples.length < 2) row.examples.push(`${run.id}: ${run.finding.detail}`);
        rows.set(key, row);
    }
}

function countFinding(outcome: Outcome, run: RunFinding): void {
    outcome.tally[columnOf(run.mode, run.pii)][run.finding.cls] += 1;
    addRows(outcome.rows, run);
}

function outcomeOf(runs: Run[], before: Map<string, Answer>, after: Map<string, Answer>): Outcome {
    const outcome: Outcome = { tally: emptyTally(), findings: [], failures: [], rows: new Map() };
    for (const entry of runs) {
        const base = before.get(entry.id);
        const cand = after.get(entry.id);
        if (base === undefined || cand === undefined) fail(`no answer for ${entry.item.id} (${entry.tier})`);
        const found = findingsOf(entry, base, cand);
        if (found.length === 0) outcome.tally[columnOf(entry.variant.mode, entry.variant.pii)].same += 1;
        for (const run of found) countFinding(outcome, run);
        outcome.findings.push(...found);
        const failure = failureOf(entry, cand);
        if (failure !== null) outcome.failures.push(failure);
    }
    return outcome;
}

function printTally(tally: Tally): void {
    const header = ['mode', 'same', ...CLASSES];
    const count = (column: Column, cls: string): string =>
        String(tally[column][cls as FindingClass | 'same']);
    const body = COLUMNS.map((column) => [column, ...header.slice(1).map((cls) => count(column, cls))]);
    const rows = [header, ...body];
    const widths = header.map((_, i) => Math.max(...rows.map((row) => (row[i] as string).length)));
    for (const row of rows) console.log(row.map((cell, i) => cell.padEnd(widths[i] as number)).join('  '));
}

function printRules(title: string, rows: Map<string, RuleRow>): void {
    const sorted = [...rows].sort((a, b) => b[1].count - a[1].count);
    if (sorted.length === 0) return;
    console.log(`\n${title} (class, mode, rule, runs, examples):`);
    for (const [key, row] of sorted.slice(0, 40)) {
        const [cls, mode, rule] = key.split('|');
        console.log(`  ${cls} ${mode} ${rule} x${row.count}`);
        for (const example of row.examples) console.log(`      ${clip(example, 100)}`);
    }
    if (sorted.length > 40) console.log(`  ... ${sorted.length - 40} more rows`);
}

function describe(run: RunFinding): string {
    const { finding } = run;
    const rules = finding.rules.join(',') || '-';
    const column = columnOf(run.mode, run.pii);
    return `[${finding.cls}] ${column}/${run.tier} ${run.id} rules ${rules}: ${finding.detail}`;
}

function describeFailure(item: Failure): string {
    const column = columnOf(item.mode, item.pii);
    return `[${item.check}] ${column}/${item.tier} ${item.id} (${item.kind}): ${item.reason}`;
}

/** The first `show` lines and a count of the rest. */
function listed(items: string[], show: number): string[] {
    if (items.length <= show) return items;
    return [...items.slice(0, show), `... ${items.length - show} more`];
}

function argOf(args: string[], name: string): string | undefined {
    const at = args.indexOf(name);
    return at === -1 ? undefined : args[at + 1];
}

function reportAndExit(problems: string[]): never {
    if (problems.length === 0) {
        console.log('\nrelease-diff: pass');
        process.exit(0);
    }
    console.error(`\nrelease-diff: FAIL\n  ${problems.join('\n  ')}`);
    process.exit(1);
}

async function main(): Promise<void> {
    const args = process.argv.slice(2);
    const show = Number(argOf(args, '--show') ?? '25');
    const seed = Number(argOf(args, '--seed') ?? DEFAULT_SEED);
    const baseline = argOf(args, '--baseline') ?? lastRelease();
    const candidate = argOf(args, '--candidate');
    const started = Date.now();
    const deadline = setTimeout(() => fail('the run exceeded its deadline'), DEADLINE_MS);
    const changes = readChecked<{ baseline: string; entries: Approval[] }>(
        join(SPEC, 'changes', 'unreleased.json'),
        join(SPEC, 'schema', 'changes.schema.json'),
    );
    const gapsFile = join(SPEC, 'gaps.json');
    const gaps = readChecked<{ gaps: Gap[] }>(gapsFile, join(SPEC, 'schema', 'gaps.schema.json'));
    const titles = gapTitles(readFileSync(join(SPEC, 'SPEC.md'), 'utf8'));
    const cases = [...allCases(), ...vectorFileCases(), ...propertyCases(seed, loadVectors())];
    const runs = runsOf(cases);
    const short = git(['rev-parse', '--short', `${baseline}^{commit}`]);
    console.log(`release-diff: baseline ${baseline} (${short})`);
    console.log(`  candidate ${candidate ?? 'working tree'}`);
    console.log(`  ${cases.length} cases, ${runs.length} runs per build`);
    const baselineEntry = buildPackage(baseline);
    const candidateEntry = buildPackage(candidate);
    const [before, after] = await Promise.all([answers(baselineEntry, runs), answers(candidateEntry, runs)]);
    clearTimeout(deadline);
    const outcome = outcomeOf(runs, before, after);
    console.log('');
    printTally(outcome.tally);
    printRules('changed output per rule', outcome.rows);
    const scope = approvalScope(changes.baseline, baseline);
    const approvals = scope === 'apply' ? changes.entries : [];
    const judged = judge(outcome.findings, approvals);
    const known = judgeGaps(outcome.failures, gaps.gaps);
    const failuresFile = argOf(args, '--failures');
    if (failuresFile !== undefined) writeFileSync(failuresFile, `${JSON.stringify(outcome.failures)}\n`);
    const visible = judged.approved.filter((run) => run.finding.cls === 'leak');
    console.log(`\napproved changes: ${judged.approved.length - visible.length} runs`);
    console.log(`now visible (approved leaks): ${visible.length} runs`);
    const visibleRows = new Map<string, RuleRow>();
    for (const run of visible) addRows(visibleRows, run);
    printRules('now visible per rule', visibleRows);
    const ignored = `approvals are for ${changes.baseline}, baseline is ${baseline}`;
    if (scope === 'newer-baseline') console.log(`${ignored}: empty spec/changes/unreleased.json`);
    if (scope === 'other') console.log(`${ignored}: the approvals do not apply`);
    const covered = outcome.failures.length - known.unknown.length;
    console.log(`known gaps: ${gaps.gaps.length} entries cover ${covered} failing runs`);
    const closure = argOf(args, '--seed') === undefined ? known.closed : [];
    const unchecked = closure.length === 0 && known.closed.length > 0;
    if (unchecked) console.log('gap closure is not checked with --seed');
    const problems = [
        ...gapProblems(gaps.gaps, titles),
        ...broadLeakApprovals(approvals, cases.map((item) => item.id)),
        ...listed(judged.failing.map(describe), show),
        ...judged.stale.map((entry) => `stale approval: ${entry.class} ${entry.mode} ${entry.case}`),
        ...listed(known.unknown.map(describeFailure), show),
        ...closure.map((gap) => `gap closed: delete the entry ${gap.id}`),
    ];
    console.log(`took ${Math.round((Date.now() - started) / 1000)} s`);
    reportAndExit(problems);
}

await main();
