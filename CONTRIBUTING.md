# Contributing

Thanks for helping. This file covers the repository layout, the checks you can run and how pull requests
work. The release procedure is in [`RELEASING.md`](RELEASING.md); report vulnerabilities privately as
described in [`SECURITY.md`](SECURITY.md).

## Repository layout

| directory | what |
|---|---|
| [`spec/`](spec) | the rules, word lists, thresholds and algorithms as data (`rules.json`, `keys.json`, `algorithms.json`), the normative [`SPEC.md`](spec/SPEC.md), JSON Schemas, conformance vectors, the recorded golden corpus, and [`INVENTORY.md`](spec/INVENTORY.md) (the secretlint rules and how each was ported) |
| [`ts/`](ts) | `@droidrun/redaction` for Node/Bun, reads its rules from a copy of `spec/` |
| [`python/`](python) | `droidrun-redaction`, the standard and the full tier ([`python/README.md`](python/README.md)) |
| [`go/`](go) | `github.com/droidrun/redaction/go`, both tiers ([`go/README.md`](go/README.md)) |
| [`tools/`](tools) | `lint-spec`, `sync-spec`, `gen-letters`, the corpus generator, the pack check, the cross-language differential test (`tools/diff`), the release gate (`release-diff`), `release-version` |

## How it fits together

- A rule lives once, in `spec/`. A pattern is written in a portable grammar (SPEC.md section 2) that
  JavaScript, Python and Go read the same way; what a pattern cannot say is a named algorithm,
  specified step by step in SPEC.md and implemented in every language. No rule regex or word list
  is written in `ts/`, `python/` or `go/`.
- Each package embeds the spec (TypeScript: a generated module) and refuses to start on an empty rule
  set. `tools/sync-spec` generates the embedded form and its hash from `spec/`; `tools/sync-spec --check`
  fails CI and the release when one is stale.
- `tools/lint-spec` checks the spec: JSON Schemas, the grammar ban list, static ReDoS analysis
  (recheck), compilation in JavaScript, Python and Go, and a scaling test at 100 KB and 1 MB.
- `spec/vectors/*.json` are the conformance cases for both tiers and both modes. The golden corpus
  in `spec/corpus/` is the recorded output of the package before the move; the TypeScript test
  replays it byte for byte.
- `tools/diff` is the differential test: the same 19,000+ seeded cases (corpus families, every vector,
  the secretlint fixtures, the attack units at small sizes, random mixes with astral characters and lone
  surrogates) go through a TypeScript, a Python and a Go runner over one JSONL protocol
  ([`tools/diff/protocol.ts`](tools/diff/protocol.ts)), and the outputs must be byte-identical (key
  order counts, numbers are compared as doubles, hits as rule-id counts). Each runner prints its
  capabilities first, so a tier a language does not have yet is skipped and is checked automatically as
  soon as that language gets it. CI runs it as the `differential` job.
- `tools/release-diff.ts` is the release gate: the TypeScript build of the last `v*` tag and the working tree
  answer the same cases (every vector, the differential cases, the context matrix, the JSON property) in compat,
  strict and strict + `pii`. The run fails on a leak (something the last release hid is visible now, also
  as text inside a placeholder), on a change to a must-stay input (`spec/vectors/false-positives.json`), on a
  compat output change (with or without `pii`) that `spec/changes/unreleased.json` does not approve, on a
  context-matrix or JSON-property failure that `spec/gaps.json` does not list (an entry names the case ids,
  the modes and the kinds of failure it covers), and on a gap that no longer fails. The context matrix
  (`tools/lib/contexts.ts`) puts every text vector into 12 wrappers (quotes, JSON string, escaped JSON, array
  item, JSON value, `key=`, `key:`, YAML, CRLF, code fence); vectors longer than 20,000 units, and vectors
  whose input is a JSON object or array, run unwrapped only (the JSON property covers the JSON shapes). The
  JSON property (`tools/lib/json-property.ts`) redacts 2,000+ seeded JSON documents as text: the output must
  be valid JSON, never `[REDACTED:error]`, and hold no planted secret. CI runs it as the `release-diff` job.

## Commands

```sh
bun tools/diff/driver.ts                       # differential test (needs ts/, tools/ and python/ installed, go on the PATH)
bun test tools/diff                            # the driver's own tests
bun test tools/lib                             # the gate's own tests (alignment, classes, gaps, matrix, property)
bun tools/release-diff.ts                      # the release gate (needs ts/ and tools/ installed and the v* tags fetched)
bun tools/release-diff.ts --baseline v0.4.0    # against another ref; --candidate REF builds a ref instead of the working tree
bun tools/release-diff.ts --seed 7             # other JSON-property documents (gap closure is not checked then)
bun tools/release-diff.ts --failures out.json  # write every matrix and property failure, to fill spec/gaps.json
tools/release-version --check                  # npm, Python and Go carry one version
cd ts && pnpm install --frozen-lockfile && pnpm run typecheck && pnpm test && pnpm run build
cd tools && pnpm install --frozen-lockfile    # recheck, ajv for lint-spec
bun tools/lint-spec.ts                         # needs python3 and go on the PATH
bun tools/lint-spec.ts --self-test             # plants non-portable patterns, expects failures
tools/sync-spec --check                        # generated spec files up to date
bun tools/check-pack.ts                        # npm pack and import from the tarball
bun tools/gen-letters.ts --check               # the Unicode 15.0.0 letter table (downloads UnicodeData.txt; CI runs it weekly and on release, not per pull request)
```

The TypeScript package is documented in [`ts/README.md`](ts/README.md).
## Pull requests

Branch from `main`. CI must be green before review.

- **One rule family per pull request** (cards, keyword pairs, OTP, localized keys ...). A review cannot
  sample a change that touches six.
- **Vectors for every rule change.** Add a must-hit vector (the secret is hidden) and a must-stay vector (the
  ordinary text next to it stays) in `spec/vectors/`, in `compat`, and a `"mode": "strict"` and a strict +
  `"opts": { "pii": true }` twin where the rule runs there. The context matrix then checks both in 12 wrappers.
  All three implementations must keep producing byte-identical output (`tools/diff`).
- **The release gate is green** (`bun tools/release-diff.ts`). A behaviour change it reports is listed in
  `spec/changes/unreleased.json` (`class`, `mode`, `case`, and a one-sentence `reason` that goes into the
  CHANGELOG). A compat-mode change needs it, with or without `pii`; so does any leak, must-stay or unaligned
  finding. An entry that matches nothing fails the run. A documented narrowing that makes text visible is a
  `leak` entry with a narrow `case` (one case id, or `matrix:FILE:CASE:*`); the report lists those runs under
  "now visible", and the CHANGELOG lists them under "Now visible". For a text that is a valid JSON document
  the gate does not count JSON syntax (braces, commas, the quotes around a string) as hidden or shown. The
  file names the release its entries were approved against (`baseline`) and the gate ignores them once the
  last release is newer.
- **Closing a gap deletes its entry** in `spec/gaps.json`. The gate fails when an entry no longer fails. A new
  miss that you decide to keep is a new entry tied to a bullet of SPEC section 15 "Known detection gaps".
- **The release bump is its own pull request** (see [`RELEASING.md`](RELEASING.md)).
