# Redaction spec

Normative description of what `droidrun/redaction` detects and how it rewrites text and JSON
values. The TypeScript package (`ts/`) implements it; Python and Go implement the same spec and
must give byte-identical output. The data lives next to this file (`rules.json`, `keys.json`,
`algorithms.json`); this document defines how to read it and every algorithm the data cannot
express. A Python or Go developer can implement the standard tier from this file and the
vectors alone, without reading the TypeScript.

Words in capitals (MUST, MUST NOT, MAY) are used in the RFC 2119 sense.

Contents: 1 Scope and units, 2 Portable grammar, 3 Spec files and macros, 4 Detection (4.1 to 4.10 standard
tier, 4.11 to 4.17 full tier, 4.18 strict pairs, 4.19 to 4.24 and 4.26 to 4.31 the `pii` group, 4.25 mnemonics), 5 Shared algorithms, 6 Key names, 7 Placeholders, hits and splicing, 8 JSON
contract, 9 Tiers and modes, 10 ReDoS rules, 11 Metadata, 12 Spec integrity, 13 TypeScript extensions,
14 Conformance vectors, 15 Known portability risks.

## 1. Scope and units

A **text** is a sequence of UTF-16 code units. The **normative unit is the UTF-16 code unit**,
because the TypeScript implementation counts, slices and reports offsets in code units and its
output is the reference. Everything below that mentions a length, offset, window, cap or bound
counts code units.

- An astral character (U+10000 and above) is two units, a high surrogate then a low surrogate.
- A lone surrogate is a unit like any other. It is allowed in input and MUST be copied to the
  output unchanged when it is not inside a redacted range.
- Python strings are sequences of code points. An implementation MUST convert the input so that
  each code unit is one character (`chr(unit)` per unit; Python allows lone surrogates in `str`)
  before matching and counting, and convert back for output. Offsets are unit offsets.
- Go strings are UTF-8. An implementation MUST decode the input into code units, treating each
  byte sequence that is not valid UTF-8 as one U+FFFD (it is never skipped, so an invalid
  sequence still counts as one unit and can be redacted around). Matching over code units is
  done by mapping every unit in D800 to DFFF to a character that no pattern of the spec mentions
  (for example U+F0000 + (unit minus D800)); every pattern class is either an explicit list of
  BMP characters or a negated list, so any injective mapping of surrogate units to unlisted
  characters gives the same matches. Offsets are unit offsets. An implementation MAY search a slice of
  the text only when no pattern can observe context outside the slice. With the anchor-free grammar of
  section 2 the only context-sensitive token is the word boundary `\b` (the linter bans `^`, `$`, `\B`,
  `\A`, `\Z`, `\G` and lookaround), so a search of a slice MUST give `\b` the real neighbouring character
  of the whole text at both slice edges (Go does this); the simple way is to search the whole text with
  offsets.
- Output is the input with ranges replaced (section 7). Characters outside the ranges are copied
  exactly.

**Hit**: `(ruleId, start, end)`, a half-open unit range with `0 <= start <= end <= length`.

## 2. Portable grammar

Every pattern in `rules.json` and `algorithms.json` is written in the grammar below. It is the
intersection of JavaScript (no flags but the scanning flags), Python `re` with `re.ASCII`, and Go
`regexp` (RE2), so that one pattern string has the same meaning in all three. `tools/lint-spec`
enforces it.

Allowed: literals; a backslash before any ASCII punctuation character or the space (the linter's
list: `\ [ ] ( ) { } . * + ? | ^ $ - / " ' : < > = ! , ; # & % @ ~` and the backtick, `_`, space);
the word boundary `\b`; explicit classes `[...]` and negated
classes `[^...]` that list characters or ranges; alternation `|`; groups `(...)` (capturing) and
`(?:...)`; the quantifiers `* + ?` and `{n}`, `{n,}`, `{n,m}`; the lazy form `?` only on a
bounded quantifier with maximum at most 64.

Banned:

| construct | why |
|---|---|
| `\s \S \w \W \d \D` | their sets differ per engine; write the class out. The JS `\s` set is the macro `WS` (section 3) |
| `.` | differs on line terminators; write the class |
| flags `i`, `m`, `s`, `u`, `v`, inline flags `(?i)` | case folding and anchors differ; write both cases (`[aA]`) |
| `^`, `$` | anchors differ with multiline; the engine searches, it never anchors a rule |
| lookahead `(?=` `(?!`, lookbehind `(?<=` `(?<!` | not in RE2; the rule kinds of section 4 say what they need instead |
| back-references `\1`, `\k<n>`, named groups `(?<n>` | not in RE2 |
| `\n \t \u{...} \p{...} \x..` and other escapes | differ; put the literal character in the class |
| repeat bound above 1000 | RE2 limit; a longer window is a named algorithm |
| possessive quantifiers, atomic groups | not portable |
| unbounded lazy quantifier, lazy bound above 64 | cost and portability |
| a repeated group that holds a repeating quantifier (nested quantifier) | ReDoS |
| a class that starts with `]` (`[]a]`, `[^]a]`) | JavaScript reads `[]` as an empty class, Python and Go read `]` as a member |
| a surrogate unit (an astral character or a lone surrogate) in pattern text | one character in Python and Go, two units in JavaScript |
| a pattern that can match the empty string (a zero-length match on `''`, `'a'` or `' '`) | engines differ and scanners loop |
| a class field that is not exactly one class | ReDoS and engine differences hide in a "class" field |
| rule id outside `^[a-z0-9-]+$` | ids are part of the placeholder |

The linter checks **every** regex-bearing field of a rule, found by name: `pattern`, `header`, `footer`,
`prefix`, `bearer`, `bearerAlso`, `bearerWide`, `scheme`, `label`, `queryKey` and `variablePatterns` hold patterns; `notBefore`,
`notAfter` and every field ending in `Class`, `Char`, `Stop` or `End` (`afterGapClass`, `digitClass`, `identChar`, ...)
hold exactly one character class; `id`,
`kind`, `lead`, `leads`, `separator`, `footerMarker`, `requireLiteral`, `lit`, `alt`, `tails`, `magic`,
`ignoreEquals`, `userIgnoreContains`, `passwordIgnoreContains`, `passwordIgnoreEquals`, `stripLiteral`,
`newline`, `dash`, `underscore`, `check`, `plainWords`, `queryOnlyKeys`, `mode`, `ignoreSuffixes`, `ignoreAfterWords`, `ignoreAfterLabels`,
`schemeWords`, `schemeKeys` are literal text. The check looks into
nested objects and lists (the `parts` of a token). A string field with another name is an error, so a new field
cannot escape the checks.

A pattern is searched, never anchored: matches are found left to right, each starting at the
leftmost position where the pattern matches, with the preference order of Perl-style engines
(leftmost-first: alternatives and greedy/lazy quantifiers prefer in the order written). Scanning
resumes at the end of an accepted match. JavaScript, Python and Go agree on this for the grammar
above. Python compiles every pattern with `re.ASCII` at runtime too (so `\b` is the ASCII word
boundary: word characters are `A-Z a-z 0-9 _`), JavaScript without `u`, Go as is; `\b` has the
same meaning in all three.

Case-insensitive words are written with both cases explicitly. The spec generates them from a
word list (the word macros of section 3), so nobody writes `[pP][aA][sS][sS]` by hand.

A rule that has to look at its neighbours does not use lookaround. It uses the guard fields of the
rule kind in section 4 (`notBefore`, `notAfter`), which are defined as code, not as pattern text.

## 3. Spec files and macros

All three data files carry `"specVersion": 1`. An implementation that sees another version MUST
refuse to load. `spec/schema/*.schema.json` are JSON Schemas for the files.

`rules.json`:

- `macros`: named text snippets. A macro is a string, or a **word macro**
  `{ "join": J, "words": [[w, ...], ...] }` (or `"fromKeys": "secretWords"` instead of `words`,
  which takes the word lists of `keys.json`).
- `patterns.placeholder`: the placeholder grammar (section 7).
- `pipeline`: the ordered rule list of the standard tier in `compat` mode (sections 4.1 to 4.10); it is the v0.2.0
  contract and holds no rule of `strict` or `pii`.
- `strict`: the edits that turn the `pipeline` into the rule list of `strict` mode, a list of objects (section 4.10).
- `pii`: the ordered rules of the opt-in `pii` group (sections 4.19 to 4.24).
- `full`: the ordered rule list of the full tier, the ported secretlint preset (sections 4.11 to 4.17).

**Expansion.** Every string that is a pattern or a class is expanded before use: each `{{NAME}}`
is replaced by the macro `NAME`, repeatedly until nothing changes (nesting depth at most 8; more
is an error, an unknown name is an error). A string macro is inserted as is. A word macro is
inserted as `(?:` alternatives joined by `|` `)`; one alternative is its words joined by `J`
(J is pattern text, for example `[_-]?`); inside a word every ASCII lower-case letter `x` is
written `[xX]`, every other character as it is. The order of the alternatives is the order of the
list.

The macro `HSPACE` is `WS` without the four line terminators (U+000A, U+000D, U+2028, U+2029): spaces that do not
start a new line.

The macro `WS` is the exact JavaScript `\s` set written out, as characters (not escapes): U+0009,
U+000A, U+000B, U+000C, U+000D, U+0020, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F,
U+205F, U+3000, U+FEFF. It is used inside classes as `[{{WS}}]` or `[^{{WS}}...]`. Nothing else is
whitespace anywhere in the spec: **trim** removes characters of this set from both ends of a
string.

**Lower-casing** in the spec (`lower`) maps `A` to `Z` to `a` to `z` and U+212A (KELVIN SIGN) to
`k`, and changes nothing else. Every comparison of words and every `lower(x) ==` test below uses
it (JavaScript `toLowerCase` gives the same result on every string such a comparison can match).

`keys.json` (section 6) and `algorithms.json` hold word lists and numeric parameters (and the letter table
of section 5.6); they are named where they are used.

## 4. Detection

Sections 4.1 to 4.10 and 4.25 define the standard tier, plus 4.18 in `strict`. Sections 4.11 to 4.17 define the full tier;
4.19 to 4.24 and 4.26 to 4.31 define the opt-in `pii` group. `detect(text, mode, pii)` returns the merged hits of the standard tier,
with `mode` (`compat` or `strict`, section 9) and `pii` (boolean, default false, section 9.5).

1. Let `hits` be empty. For each rule of the rule list of `mode` (4.10) in order, then, when `pii` is true, for each rule
   of `pii` in order, run the rule kind below on the whole text. It returns ranges in the order given by its kind.
   Append `(rule.id, start, end)` for each range to `hits`. Several entries may share an id.
   Scan PII `phone` and `card` outside the `iban` hits as specified in 4.24; standard and full-tier hits are not dropped.
   For mnemonic word runs, use the other selected ranges as boundaries (4.25), including PII and, in full-tier
   detection, full-tier hits. This does not change hit precedence on equal starts.
2. Return `merge(hits)` (section 7).

In `compat` without `pii` the rules never see a text shorter than `text.minScanLength` (8): `redact` returns it
unchanged (section 9, the v0.2.0 contract). In `strict`, and in any mode with `pii`, a text of any length is scanned
(`dr_sk_a`, `token=x`, `a@b.xx`). A range returned by a rule has `start <= end`; rules drop empty ranges where noted.

**Placeholder test of a range** `isPlaceholderValue(text, start, end)`: let `e` be the end of the
placeholder (section 7) that starts exactly at `start`, or none; true when `e` exists and `e >= end`.
This is the idempotence guard: a value that already is (the start of) one of our placeholders is
never redacted again.

Rule kinds. `P` is the expanded pattern text; `scan(P)` is the global search of section 2.

### 4.1 `regex`

Fields: `pattern`, optional `group` (default 0), `notBefore`, `notAfter`, `requireClass`,
`requireLiteral`, `dropPlaceholder`, `ignoreEquals`, `ignoreStatusWords`, `ignoreSuffixes`, `ignoreAfterWords` with `afterGapClass`, `ignoreAfterLabels`,
`ignoreBeforeClass`, `ignoreAfterClass`, `numericEdges`, `ignoreDate`, `weak`, `check` with `minColons`, `trimGroups` (4.23).

1. Find matches of `pattern` left to right. The candidate range is the whole match, or the span of
   capture group `group`.
2. **Guards** (only when `notBefore` or `notAfter` is present; they are allowed only on a pattern
   of fixed match length, so that resuming one unit later is exact). For a match `[s, e)`: it is
   refused when `s > 0` and the unit `text[s-1]` is in the class `notBefore`, or when `e < length`
   and `text[e]` is in the class `notAfter`. A refused match restarts the search at `s + 1`. An
   accepted match restarts at `e`.
3. **Filters** on the candidate, all that are present: `requireClass`: the candidate text contains
   a unit of the class; `requireLiteral`: it contains the literal; `dropPlaceholder`: it is not an
   `isPlaceholderValue`; `ignoreEquals`: its text is not equal to one of the listed strings (exact, case
   sensitive); `ignoreStatusWords`: `lower(candidate)` is not in `rules.json`'s shared `statusWords` list (4.18);
   `ignoreSuffixes`: `lower(candidate)` does not end with one of the listed literals (the file
   extensions after the host of an email); `ignoreAfterWords`: the **word before the match** (below) is not one of
   the listed words; `ignoreAfterLabels`: skip up to 64 ASCII space, tab, colon, equals or hash units before
   the whole match. Reject if a listed label (one or more words) ends there (ASCII case-insensitive, literal internal
   spaces, preceded by start of text or a non-`[A-Za-z0-9_]` unit); `ignoreBeforeClass` / `ignoreAfterClass`: the unit before the **whole match** is not in the class,
   and the unit after it is not in the class (the match is not a piece of something longer; unlike `notBefore` and
   `notAfter` they apply to a pattern of any length, and a dropped match is consumed); `numericEdges` and `ignoreDate`: apply the numeric fragment and date guards of 5.9; `check`: the named check of 5.8 or 5.9 accepts
   the candidate (`minColons` is the IPv6 argument). An unknown
   `check` name stops the package at load time. A candidate that fails a filter is dropped (the search is not
   restarted: the match was consumed).

   **Word before the match.** Let `s` be the start of the **whole match** (not of the group), `g` be `s` minus
   the length of the maximal run of units of `afterGapClass` (none when the field is absent) that ends at `s`, and
   the word be the maximal run of ASCII letters `A-Z a-z` that ends at `g`, lower-cased (`lower`, section 3). It is
   empty when no letter stands there. (`version 1.2.3.4`: the word before `1` is `version`.)
4. Output the surviving candidates in order. A rule with `trimGroups` (4.23) outputs the trimmed part of a candidate
   that fails only its `check`.

`weak` (boolean, default false) changes nothing in how the rule scans or filters; it only decides whether the hits count as
selected ranges for the `mnemonic` rule (4.25).

**A `regex` rule has either a capture `group` or guards, never both.** The guarded path reports whole matches
(it restarts one unit after a refused match, which is exact only for a fixed-length whole match), so a group
there is ambiguous; `tools/lint-spec` rejects the combination.

A match of `group` where the capture group **did not participate** in the match (it is in an alternative
that was not taken) has no span: the match is dropped, nothing is output for it. A rule pattern never matches
the empty string (the linter rejects such patterns), so the empty-match case does not arise; if an engine
reports an empty match anyway, the search position advances by one unit before the next search (the
ECMAScript `matchAll` rule).

### 4.2 `dotted-token`

Fields: `lead` (`eyJ`), `separator`, `segmentClass`, `wordClass`, `minSegment`, `segments`.
This is the JSON Web Token shape. It is the same as the (non-portable-bound, quadratic)
expression `\b lead SEG{min,} (separator SEG{min,}){segments-1} \b` but linear.

Let `isWord` be `wordClass` and `boundary(i)` be true when exactly one of `text[i-1]`, `text[i]`
is a word unit (outside the text counts as not a word unit).

1. Candidate starts are the positions of `lead` in increasing order, except those below `skipUntil`
   (initially 0) and those where `boundary(start)` is false.
2. At a start, let `p = start + length(lead)`. For segment number 1 to `segments`: let `run` be the
   maximal run of `segmentClass` units from `p`, `L` its length. If `L < minSegment`, the start
   fails. For every segment but the last: the unit after the run MUST be `separator`, else the
   start fails; set `p` to just after it. For the last segment: take the largest `t` with
   `minSegment <= t <= L` such that `boundary(p + t)` holds; none: the start fails. The match is
   `[start, p + t)`.
3. A failing start sets `skipUntil` to the end of the first segment's run (no other start inside
   that run can succeed). A match is output, and the next search position is its end.

### 4.3 `pem-blocks`

Fields: `header`, `footer`, `footerMarker`, `bodyChar`, `bodyLimit`.

1. Find all matches of `header` first (left to right, non-overlapping). Let `covered = 0`.
2. For each header match `[s, b)` in order: skip it if `s < covered`. Let `limit = min(length, b +
   bodyLimit)`. Let `bodyEnd` be the first index in `[b, limit)` whose unit is not in `bodyChar`,
   or `limit`. Let `f` be the first index `i` in `[b, bodyEnd)` where the literal `footerMarker` starts
   (the marker may run past `bodyEnd`, but it must **start** before it). If `f` exists and `footer`
   matches exactly at `f` (anchored there), then `covered = ` end of that match; otherwise
   `covered = bodyEnd`.
3. Output `[s, covered)`.

**The footer search is bounded**: it looks only at starts in `[b, bodyEnd)`, never to the end of the text. A
search to the end of the text finds the same `f` whenever one counts, but costs time proportional to the whole
remaining text per header, which is quadratic on `-----BEGIN PRIVATE KEY-----!` repeated. With the bound, the
windows of successive headers overlap by less than the marker length (the next header starts at or after
`covered >= bodyEnd`), so the rule is linear. An implementation MAY additionally cache the next marker
position, but the bound is what the spec requires.

An unterminated block is therefore redacted through the end of its body-looking run (fail
closed). The body class includes `\`, so keys written with literal `\n` in JSON text are covered.

### 4.4 `cookie-lines`

Fields: `prefix`, `plainChar`, `escapeStop`, optional `requireLiteral`, `dropPlaceholder`.

For each match of `prefix` (found with the search of section 2): the value starts at the end of the
match, `v`. Its end is `runEnd(v)` of the **guarded run** (section 5.1) with `plainChar` and
`escapeStop`, unbounded. If the run is empty, the search restarts at `matchStart + 1` and nothing
is output. Otherwise the search restarts at the run end, and the range `[v, runEnd)` is output when
it passes the filters of 4.1 step 3.

### 4.5 `auth-values`

Fields: `bearer`, optional `bearerAlso`, `bearerWide` and `header` (a list of patterns), `scheme`, `valueClass`,
`minValueLength`, `lowerClass`, `upperClass`, `wordClass`, `plainWords`.

The rule outputs the Bearer ranges in pattern order, then the scheme ranges, both filtered by step 3, then the header
ranges from step 4. Matches within a pattern are in text order.

1. **Bearer**: output the range of capture group 1 for each match of `bearer`, then `bearerAlso` and `bearerWide` when
   present. Each searches independently, so wider matches cannot suppress narrower hits.
2. **Scheme** (`Basic` / `Token`, also ordinary words): for each match of `scheme` (it ends after
   the whitespace): `v` is the match end; `end` is the end of the maximal run of `valueClass` from
   `v`. Reject when any of: `end - v < minValueLength`; **plain word**: the maximal run of
   `lowerClass` from `v` is non-empty and its end is followed by a non-word unit or the text end
   (`wordClass` units are word units); **Capitalized word**: `text[v]` is in `upperClass`, the
   maximal run of `lowerClass` from `v + 1` is non-empty, and its end is followed by a non-word
   unit or the text end. A rejected match restarts the search at `matchStart + 1`. An accepted one
   outputs `[v, end)` and restarts at `end`.
3. **Filter**: drop a range when `lower(text[start..end])` is in `plainWords` ("Missing or invalid
   bearer token" is prose), or when it is an `isPlaceholderValue`.
4. **Authorization header**: each `header` pattern captures the value, scheme and argument as groups 1, 2 and 3.
   The scheme cannot start with a quote. For an unquoted header, the value ends at CR, LF or the end of the text;
   for a quoted header, the value stops before the matching closing quote on the same line. Output group 1 unless
   the scheme is Bearer (ASCII case-insensitive) or the argument is an `isPlaceholderValue`.

### 4.6 `keyword-pairs`

Fields: `prefix`, `plainChar`, `escapeStop`, `minValueLength`, `window`, `identChar`,
`labelLookback`. The generic keyword rule: a credential keyword anywhere in an identifier
(`session_token:`, `clientSecret=`), a separator, then a value that has evidence of being
secret. The `prefix` pattern holds the keyword, up to 64 identifier units, an optional quote
(escaped any number of times) and the separator.

Scan `prefix` from position 0. For each match `m` (start `ms`, end `v`):

1. `valueEnd = guardedRunEnd(v)` with `plainChar` / `escapeStop`, at most `window` (256) units. If
   `valueEnd - v < minValueLength` (8): restart the search at `ms + 1`; no range.
2. `label = labelStart(ms)` (5.2). `[start, end) = trimQueryValue(label, [v, valueEnd))` (5.3).
3. The candidate is **accepted** when `end > start`, it is not an `isPlaceholderValue(start, end)`, and
   `hasValueEvidence(text[start..end])` (5.4). Also reject a candidate that
   consists of one complete placeholder followed by a single `}`. The brace belongs to the surrounding text.
4. Not accepted: restart the search at `v` (the start of the rejected value, so a value that is itself a
   label still starts its own pair; this keeps `a_token=a_token=...` linear).
5. Accepted: if `end - start == window` the value filled the capture window and is **extended**: the
   end becomes `guardedRunEnd(end)` unbounded (done only now, so a rejected candidate never rescans
   its run; no suffix of a long secret is left behind). Output `[start, end)` and restart the search
   at `max(end, v)`.

### 4.7 `quoted-pairs`

Fields: `label` (ends at the opening quote; capture 1 = the escape backslashes before the quote,
capture 2 = the quote character), `valueLimit` (1024).

For each match of `label` (restart at the end of the previous accepted value, below): `from` is the
match end, `layers` the length of capture 1, `quote` capture 2, `limit = min(length, from +
valueLimit)`.

1. **Closing quote**: for `i` from `from` to `limit - 1`: if `text[i] != quote` continue. Let `run` be the
   number of consecutive `\` units immediately before `i` (not going before `from`). The quote
   closes the value when (`layers == 0` and `run` is even) or (`layers > 0` and `run == layers`).
   The value then ends at `i - run`. The first such `i` wins.
2. No closing quote found: the value is `[from, length)` (an unterminated or over-long quoted value
   fails closed: redacted to the end of the text), it is collected, and the scan of this rule
   **stops**.
3. Otherwise collect `[from, i - run)` and restart the search at `i - run`.
4. After the scan, drop collected values that are empty, an `isPlaceholderValue`, a trivial value
   (5.5) or a documentation stand-in (5.5).

### 4.8 `unquoted-pairs`

Fields: `prefix`, `plainChar`, `escapeStop`. For each match of `prefix`: `v` the match end,
`end = guardedRunEnd(v)` unbounded. Empty run: restart at `matchStart + 1`, nothing collected.
Otherwise restart at `end` and collect `trimQueryValue(matchStart, [v, end))`. After the scan, drop
values as in 4.7 step 4.

### 4.9 `query-values`

Fields: `queryKey` (a pattern with capture 1 = the parameter name; it starts at `?` or `&`),
`queryOnlyKeys`, `valueEnd`, `nestedEnd`, `nestedLimit` (4096), `decodeBudget` (1,000,000),
`dropPlaceholder`. Redacts the values of secret-named URL query parameters.

`isSecretParam(k)` is `isSecretKeyName(k)` (section 6) or `lower(k)` in `queryOnlyKeys` (`code`,
`sid`, `session`, `otp`, `pwd` are ordinary words in JSON, secret only in a URL query).

`percentDecode(x)` is ECMAScript `decodeURIComponent`, except that it never fails: on a malformed
sequence it returns `x` itself, unchanged and whole (never a partial decoding). Exact steps, over the units
of `x`:

1. Walk `x` left to right. A unit other than `%` is copied. (`+` is copied: it is **not** a space.)
2. A `%` must be followed by two hexadecimal digits (`0-9 a-f A-F`), else `x` is malformed. Let `b` be the
   byte they give.
3. If `b < 0x80` the byte is the character `b`. Otherwise it is the first byte of a UTF-8 sequence: count its
   leading one bits `k`; `k == 1` or `k > 4` is malformed. The next `k - 1` units MUST each be `%` and two hex
   digits giving a byte of the form `10xxxxxx`, else malformed. Compute the code point from the bits. It is
   malformed when it is overlong (below `0x80`, `0x800`, `0x10000` for `k` = 2, 3, 4), when it is in
   `0xD800` to `0xDFFF`, or above `0x10FFFF`.
4. The result is the text of the copied units and decoded characters; an astral character is two UTF-16 units
   (every later step, including `hasSecretQueryParam`, works on units).

Not conforming: Python `urllib.parse.unquote` (it replaces errors with U+FFFD and decodes the rest) and Go
`url.QueryUnescape` (it turns `+` into a space). Python: decode the byte runs with a strict UTF-8 decoder
(`errors='strict'`), on any error return `x`. Go: implement the steps above (`url.PathUnescape` neither
validates the UTF-8 nor rejects the same sequences).

`budget = decodeBudget`. Scan `queryKey` from 0. For each match: `v` is the match end, `key =
percentDecode(capture 1)`.

1. `isSecretParam(key)`: `end` = first index `>= v` whose unit is in `valueEnd` (or the length); if `end > v`
   output `[v, end)`. Restart the search at `max(v, end)`.
2. Otherwise, if `budget <= 0` continue (restart at `v`, the normal continuation). Else the nested
   value is the units from `v` up to the first unit in `nestedEnd`, at most `nestedLimit`; call its
   end `e`. `budget -= e - v`. `raw = text[v..e)`. If `raw` has no `%`, continue. `decoded =
   percentDecode(raw)`. If `decoded != raw` and `hasSecretQueryParam('?' + decoded)` then output `[v, e)`.
   Restart at `v`.
3. `hasSecretQueryParam(s)`: scan `queryKey` over `s`; true when any match has `isSecretParam
   (percentDecode(capture 1))`.

After the scan drop ranges that are empty or an `isPlaceholderValue` (`dropPlaceholder`).

### 4.10 Rule order of the standard tier

`rules.json` lists the pipeline in this order, and the order is normative because equal-start hits
keep the first rule's id (section 7): `jwt`, `gcp-api-key`, `xai-api-key`, `platform-token`,
`platform-key`, `github`, `aws`, `slack`, `stripe`, `private-key`, `openai`, `url-credentials`,
`cookie`, `auth-header`, then `generic-keyword` (keyword pairs, quoted pairs, unquoted pairs in
that order), then `key-context` (query values), then `mnemonic` (4.25).

**The rule list of a mode.** `pipeline` must contain exactly one rule of kind `mnemonic`. Select it by kind,
prepare it once for both modes, and give it the precedence listed above regardless of its position in `pipeline`.
Run it with the other selected ranges as specified in 4.25. For the other rules, `compat` uses `pipeline` as
written (section 9) and `strict` applies the edits in `rules.json` `strict`, in order. An edit is an
object with `id` and/or `kind`: it matches every entry of the list whose `id` and `kind` equal those given (the
list as the earlier edits left it); an edit that matches no entry stops the package at load time, and `tools/lint-spec`
checks it. An edit has `set` (an object whose fields replace the fields of every matched entry) or `add` (a rule
inserted right after the matched entry; the edit must match exactly one entry). There is no edit that removes or
replaces a rule: **strict is a superset of 0.3.0 strict** (section 9).

The following rule-list edits apply only in `strict`. The placeholder-brace guard in 4.6 is part of the shared
`keyword-pairs` scanner, not a rule-list edit.

1. `platform-key` reads `dr_sk_` in any letter case, with any non-empty body and without a word boundary before it
   (`dr_sk_first`, `DR_SK_...`, `x_dr_sk_...`, an escaped `\n` or `%22` before it).
2. `auth-header` also scans Bearer credentials with internal punctuation and quoted credentials with spaces.
   Trailing prose punctuation stays. The `header` patterns cover short Basic, Digest and custom credentials while
   leaving Bearer to the individual credential scans (4.5).
3. `keyword-pairs` (prefix), `quoted-pairs` (label) and `unquoted-pairs` (prefix) accept `=>` and `:=` as a separator
   next to `:` and `=`, so `password => "x"` is a pair and `token=>abc` is a fixed point of redaction.
4. The `key-pairs` rule of 4.18 is **added** right after the unquoted pairs.
5. Strict regex rules recognize session labels and scheme-prefixed assignments before the generic pair rules.
   Quoted session values must close on the same line. Bare session assignments keep the shared status words (4.18)
   and the literal `started`.
6. **Secrets in prose.** Three `regex` rules (4.1), id `generic-keyword`, are **added** right after the `key-pairs` rule
   (4.18). They find a secret that follows a secret word in a sentence without `:`, `=` or `=>`. All three take
   capture group 1 as the range, require a unit of the class `PROSE_SIGNAL` in it (a digit or one of `! @ # $ % + ~`: the
   value must look like a secret, so `the password field is required` stays), and drop an `isPlaceholderValue`. The
   value is the macro `PROSE_VALUE`: 4 or more units that are not white space, `,` `;` quotes, `<` `>`, braces, brackets or
   `\`, the last one not in `. ! ? : )`: a trailing run of `! ? . , ; : )` is not part of the value and stays
   (`my password is hunter2!` masks `hunter2`), and the digit or symbol must stand inside the value
   (`password is required!` stays). The words are the macro `PROSE_WORDS` (`password`, `passwd`,
   `passphrase`, `secret`, `token`, `pin`, `api key`, `access token`, `auth token`; `api_key` and `api-key` too), in
   any letter case.
   - *Word and value*: `\b` word `\b`, horizontal space, then up to 3 more words of the list or `is`, `was` or `to`,
     each followed by one horizontal space, then the value (`the password hunter2 was rejected`,
     `my password is hunter2`, `set the password to Temp2026x`, `secret token hunter2`: a word of the list is no
     value, so the next one can start the value).
     The rule skips a match whose word before the label (`ignoreAfterWords` with a gap of space, tab or `-`) is
     `time`, so `one-time password is 123-456` stays to the `otp` rule of `pii`.
   - *Login*: `login`, `log in` or `sign in`, `with`, a user of 1 to 64 units without `/`, a `/` between horizontal
     spaces, then the value (`login with bob / hunter2`; `login with your email / phone` stays).
   - *Encoded assignment*: a word, preceded by a word boundary, `_` or `-`, then `%3D` or `%3A` (any case) and the
     value as 4 or more of an unreserved unit (`A-Za-z0-9._~!*+-`) or a percent escape other than `%26`, so the
     value stops at an encoded `&` (`token%3Dhunter2`, `DB_PASSWORD%3Dhunter2%26user%3Dbob`).
   All three rules are **weak** (field `weak`, 4.25): their ranges redact like any other, but the mnemonic stage does
   not take them as boundaries, so `password +abandon ability able ...` (a seed phrase after a symbol) stays one
   phrase (4.25) and the merge of section 7 gives one placeholder over the whole run.
   A single word with no digit or symbol after it (`password reset`), a value of 3 units or fewer (`password 12`) and
   a mixed-case word without digit (`CorrectHorse`) stay visible. The rules run in `strict` and in `strict` with
   `pii`; `compat` does not read them.

**Superset.** For every input, the `strict` of this version redacts every range the `strict` of 0.3.0 redacted, with
one narrow exception: where `=>` or `:=` is the separator, 0.3.0 read the `>` or `=` as the first unit of the value, so
it redacted that unit and judged the value with it (`secret:=changeme` gave the range `=changeme`, a stand-in
`changeme` now stays; `bearer:=hunter2` passed the 8-unit test only because of the `=`). The merge (section 7) unions
the hits of the old and the new rules, which is why a new rule is added and an old one is never replaced.

### 4.11 `token` (full tier)

A key format: literals and runs of units of a class, an optional letter guard in front, and a class that must
not follow. It is what the upstream expression `(?<!\p{L})PREFIX[CLASS]{a,b}(?![CLASS2])` means, written without
backtracking. Fields: `parts` (list), optional `letterGuard` (boolean), `notAfter` (a class), `check`
(`base64-json`) and `checkFrom` (a unit offset, default 0).

A part is one of: `{lit}` (a literal); `{alt}` (a list of literals, none a prefix of another; the first that
matches at the position is taken); `{runClass, min, max}` (a run of units of the class, with optional `tails`);
`{opt}` (a list of literals and fixed runs; tried first, then skipped when the rest of the shape fails). The first
part is a `lit` or `alt`.

`scanToken(text)`: for each position `s` where a first literal starts (left to right, each position once):

1. If `letterGuard` and the letter guard (5.6) refuses `s`: go on with `s + 1`.
2. Match the parts in order from `s`, with `p` the current position:
   - `lit` / `alt`: the text at `p` starts with the literal; `p` moves past it.
   - a **fixed run** (`min == max`, no `tails`): the next `min` units are all in the class.
   - a **variable run**: let `end` be the end of the **maximal** run of the class from `p` and `n = end - p`.
     Without `tails`, `min <= n <= max` is required. With `tails`: the first tail (list order) the run ends with
     (the units of the tail are the last units of the run); `n` is then the run length minus the tail length, and
     `min <= n <= max` is required; no such tail fails. `p = end`.
   - `opt`: match its parts from `p`; if that and everything after it succeeds, take it; otherwise continue
     after the `opt` from `p` unchanged.
3. After the last part: if `p < length` and `text[p]` is in `notAfter`, the match fails (for an `opt` this
   makes the shape try again without it).
4. A failed shape goes on with `s + 1`. A match `[s, p)` is dropped when `check` is set and the check fails on
   `text[s + checkFrom .. p)` (the match is still consumed); otherwise it is output. Scanning goes on at `p`.

**Run memory (normative).** The end of a maximal run is measured once and reused: for every variable-run part of a
shape (not for every class: two parts of one class are two memories) an implementation keeps the last run it
measured in the scan (its start and end) and, when a later start asks for a run that begins inside it, answers
with the remembered end instead of walking the run again. Starts only move forward, so the work of one rule over
one text is linear. A memory per class is **not conforming**: the parts of one class overwrite each other, and
`ghs_1_` repeated 170 times, then `.`, then 100,000 `a` measures the long run again at every start (about 2,000
times slower than the memory per part on a 2,000,000-unit text; `tools/lib/attacks.ts` holds this attack for
every shape with repeated run classes). The memory of a part is made when the part first runs in a scan.

The maximal run equals what the backtracking expression finds under conditions that `tools/lint-spec` checks:
what follows a variable run never starts with a unit of the run's class, and a variable run at the end of the
shape (or followed only by runs with `min` 0) needs `notAfter` to contain its class, so every shorter run is
refused. A fixed run has no alternative. The checks are on the rule data, so a new rule cannot break them.

`check` `base64-json` (5.7) is used by the 1Password rule. A `check` name the implementation does not know stops the
package at load time (it is never read as "no check").

### 4.12 `dash-chain` (full tier)

Slack tokens: `\b(?:xoxb|xoxp|xapp|xoxa|xoxo|xoxr)-(?:\d-)?(?:[a-zA-Z0-9]{1,40}-)+[a-zA-Z0-9]{1,40}\b` written
without backtracking. Fields: `leads`, `separator`, `segmentClass`, `wordClass`, `maxSegment` (40), `minSegments`
(2). For each position `s` where a lead starts (left to right):

1. `s` is refused when `text[s - 1]` is a `wordClass` unit (a word boundary is needed in front: the lead starts
   with a word unit). Else go on with `s + 1`.
2. After the lead the text must have `separator`.
3. The **chain**: from the position after it, repeat: `run` is the maximal run of `segmentClass`; stop when its
   length is 0 or above `maxSegment`; otherwise record its end and, when `text[end]` is the separator, go on after
   it, else stop. Let `K` be the number of recorded runs.
4. The token ends at the last run if the unit after that run is not a `wordClass` unit (a word boundary), else at
   the run before it. `used` is the number of runs the token has (`K`, or `K - 1`). If `used < minSegments`
   the start fails (go on with `s + 1`).
5. Output `[s, end of run used)`; scanning goes on at its end.

The optional leading digit of the expression only moves the first run out of the repeated group; it never changes
the match (the same chain, the same end), so it is not part of the data.

### 4.13 `sendgrid-key` (full tier)

SendGrid keys: `(?<!\p{L})SG\.\w{1,128}\.\w{1,128}([-_]?)\w{1,128}(?!\w)` and only a match of exactly 69 units is
a key. The expression backtracks, so *which* match it finds decides what the scan consumes, even when the length
test then drops it. Fields: `lead` (`SG.`), `separator` (`.`), `wordClass`, `dash`, `maxSegment` (128), `length` (69). For each position `s` where `lead` starts:

1. Letter guard (5.6); refused: go on with `s + 1`.
2. `A` = the maximal run of `wordClass` after `lead`; its length is `1..maxSegment` and `text[end of A]` is
   `separator`, else the start fails. `p` = the position after the separator.
3. `R` = the maximal run of `wordClass` from `p`, `r` its length, `E = p + r`. `r == 0` fails. Then, in this order,
   the first that holds gives the end of the match:
   a. `r <= maxSegment`, `text[E]` is `dash`, and the maximal run `C` of `wordClass` after it has length
      `1..maxSegment`: the end is the end of `C`.
   b. `2 <= r <= 2 * maxSegment`: the end is `E`.
   Else the start fails (`s + 1`).
4. The match `[s, end)` is consumed (scanning goes on at `end`) and output only when `end - s == length`.

(These are the matches of the backtracking expression: the two runs after the separator share one run `R` unless
the joiner is the dash, and a dash can only follow a run that is not longer than `maxSegment`. The expression has
one more match, `r == 2 * maxSegment + 1` with `_` as the joiner at offset `maxSegment`; it is left out because it
changes no output: its length is above 69, so it is never a key, and it cannot hide another start, since a start
inside the match needs `SG.` and the match holds a `.` only at its separator.)

### 4.14 `pem-key` (full tier)

The private key rule of the preset: header, body of 100 to 10000 units, footer, and a body that really is the
base64 of a key. Unlike `pem-blocks` (4.3) an unterminated or invalid block is **not** a hit. Fields: `header`,
`footer` (patterns), `bodyClass` (no `-` in it), `minBody`, `maxBody`, `newline` (a line feed), `stripClass`,
`stripLiteral` (the two units `\` and `n`), `contentClass`, `padChar`, `minContent`, `magic`. The header search
resumes at `h + 1` after a failed start (a header may start inside the trailing dashes of the previous one) and
at the footer end after a hit. For each header match `[h0, h)`:

1. `E` = the end of the maximal run of `bodyClass` from `h`, `L = E - h`, `lead` = `text[h]` is `newline`,
   `trail` = `L > 0` and `text[E - 1]` is `newline`.
2. The body length is acceptable when one of `L`, `L - 1` (if `lead`), `L - 1` (if `trail`), `L - 2` (if both,
   `L >= 2`) is in `minBody..maxBody` (the expression may or may not take the line feed after the header and the
   one before the footer into the body).
3. The footer pattern must match **exactly at `E`** (anchored there; the body class has no `-`, so the body ends
   at `E`).
4. `content` = the text `[h, E)` without every unit of `stripClass` and without every occurrence of
   `stripLiteral`, scanned left to right (a unit of the class is removed; else if `stripLiteral` starts here it is
   removed as a whole; else the unit is kept). It is valid when it starts with one or more units of
   `contentClass`, then only `padChar` units, is at least `minContent` long, and starts with one of `magic`.
5. A valid block outputs `[h0, footer end)`.

### 4.15 `credential-uri` (full tier)

URLs that carry `user:password@`, from the basic-auth and database-connection-string rules. Fields: `pattern`
(capture group 1 = user, group 2 = password; every other group is non-capturing), `userMin`, `passwordMin`,
`userIgnoreContains`, `passwordIgnoreContains`, `passwordIgnoreEquals`, `userEqualsPassword`,
`variablePatterns`, `repeatRun`. For each match of `pattern` (left to right, each match consumed whether it is
reported or not), skip it when group 1 or group 2 did not take part or is empty. Otherwise report the **whole
match** when all hold (`lower` is section 3; `contains` is a substring test on the lower-cased texts):

- `length(user) >= userMin` (0 when absent); `lower(user)` contains none of `userIgnoreContains` (lower-cased);
- not (`userEqualsPassword` and `user == password`, case sensitive);
- `length(password) >= passwordMin`;
- no pattern of `variablePatterns` has a match in `password` (a search, anywhere);
- `lower(password)` contains none of `passwordIgnoreContains` and equals none of `passwordIgnoreEquals`;
- `password` is not `repeatRun` or more units that are all the same unit.

(The standard tier already replaces such a password by `[REDACTED:url-credentials]`, which the full tier then reads
as a real password: the output of the standard tier is not a fixed point of the full tier for a URL whose password
the checks reject; the upstream rules behave the same and no vector covers it.) (The basic-auth class of user and password has no `$ { } % ( )`, so the template patterns of the upstream
basic-auth rule can never match there; they are left out of that rule's data.)

### 4.16 Rule order of the full tier

`rules.json` lists `full` in the order of the upstream preset, and the order is normative for ties (below):
`aws` (key id, account id, secret access key), `privatekey`, `npm`, `basicauth`, `slack` (token, webhook),
`sendgrid`, `shopify`, `stripe`, `github` (classic, fine-grained, app installation), `gitlab`, `grafana` (cloud,
service account), `openai`, `anthropic`, `groq`, `huggingface`, `linear`, `notion`, `1password`,
`database-connection-string` (MongoDB, MySQL, PostgreSQL), `hashicorp-vault` (service, batch, recovery),
`vercel`, `databricks`, `docker`, `figma`, `cloudflare`, `tailscale`. Rule ids are the upstream ids without the
`@secretlint/secretlint-rule-` prefix.

### 4.17 Full-tier detection

`detectFull(text)`: run every rule of `full` on the text (the first `full.scanCap` units, 9.4); the hits are
`(rule id, start, end)`, stable-sorted by `start`, then by `end` (equal pairs keep rule order). The full tier's
`detect` is `merge(detectFull(text) ++ detect(text))` (section 7): the full-tier hits come first, so on an equal
start their rule id wins. The AWS secret access key rule reports the 40 units of the secret (`group` 1), not
`[match start, match start + 40]` as the upstream rule does (decided 2026-11-18); this is the only
deviation from the upstream preset, and the parity test names it. Not ported (INVENTORY.md): `gcp`,
`filter-comments`, and the two `npm` branches that need a `package.json` or `.npmrc` file name, which the package
never supplies.

### 4.18 `key-pairs` (strict)

Added to the `strict` list right after the unquoted pairs (4.10): it never replaces them, so what they redact stays
redacted. Fields: `label` (a pattern that starts at the separator `=>`, `:=`, `:` or `=`, followed by spaces that do
not start a new line (macro `HSPACE`) and an optional quote of the value: capture 1 = the escape backslashes before the
opening quote, capture 2 = the opening quote; 1 and 2 take part together or not at all), `valueLimit` (1024),
`plainChar`, `escapeStop`, `identChar`, `labelLookback`, `keyChar`, `keyMax` (64), `gapClass`, `quoteChar`, `digitClass`,
`standInMinLength` (2), `keptMaxLength` (64), `schemeWords`, `schemeKeys`, `openChar` (`{` `[`), `closeChar`
(`}` `]`), `blockChar` (`|` `>`), `markChar` (`+` `-` and digits), `breakChar` (U+000A, U+000D, U+2028, U+2029),
`indentChar` (the `HSPACE` set). The text form of the JSON key
rule of section 6: a pair `key: value` whose key the **same verdict** (`keyVerdict`, section 6) calls secret, so one list
of key names serves JSON keys and text. The key is found by looking back from the separator (step 1), so no pattern scans
an identifier at every start of the text. The kept words, the stand-ins and the number rule below are what lets short
values be redacted without redacting ordinary prose.

Scan `label` from position 0. For each match `m` (start `ms`, end `from`):

1. **Key.** Let `e` be `ms` minus the length of the maximal run of `gapClass` units that ends at `ms`. When the unit before
   `e` is `]` and the unit before that is in `quoteChar`, move `e` back over the `]` (a quoted subscript:
   `config['password'] = 'x'`). When the unit before `e` is in `quoteChar`, move `e` back over it and then over every `\`
   unit before it (an escaped quote, any number of times); the key is then **quoted**. The key is the run of at most `keyMax` units of `keyChar` that ends at `e` (the units nearest to `e`; a longer
   run gives its last `keyMax` units); with an empty run there is no key: no range, the search continues at `from`.
   `verdict = keyVerdict(key)`. When it is `none`: no range; the search continues at `from` (a pair inside the value,
   `a=password=x`, is still found).
2. **Value.** The value starts at `from`, unless step 2a moves it. Which of the five shapes it has is decided in this
   order; `covered` is the end of the last bracketed value or block scalar output (0 at the start), and a bracket or a
   block header that starts before `covered` is read as an unquoted value (2e), so nested openers cost nothing.
   a. **Next line.** When capture 2 did not take part, the key is quoted, the separator is a `:` that is not followed by
      `=` (the label did not match `:=`) and the unit at `from` is in `breakChar`, let `n` be the end of the run of
      `gapClass` units from `from`. When the unit at `n` is in `quoteChar`, the value is quoted from `n + 1` (that unit
      is its quote and `layers` is 0). When it is in `openChar`, the value starts at `n`. Otherwise nothing changes.
      So `{"token":\n "abc"` and `{"token":\n {"value": "hunter2"}}` have values, `secrets:\n  api_key: x` still has none
      under `secrets`, and a key without quotes (`token:\n "abc"`, YAML) never reads from the next line.
   b. **Quoted.** The value is quoted when capture 2 took part or step 2a found a quote. When `layers` is 0 and the
      units at `from` and `from + 1` are both the quote, it is a **triple-quoted** string: it ends at the first run of
      three quote units that starts at or after `from + 2` and before `from + valueLimit`, and its range starts at
      `from + 2` (`token = """\nsecret\n"""` hides the lines between). Otherwise it ends at the closing quote found as in
      4.7 step 1 (`layers` = the length of capture 1, `valueLimit`), with one addition: when `layers` is 0 and the unit
      before the quote is not a `\`, a quote that is immediately followed by the same quote belongs to the value (SQL and
      CSV doubled quotes: `password: 'it''s secret'` is one value, `it''s secret`) and the search goes on after the second
      one. A doubled quote never vetoes a hit the plain rule made: when the value with its doubled quotes is not
      redacted by step 3 (`token="abc""_here"` reads `abc""_here`, a stand-in) but the value up to the first closing
      quote is, that shorter range is output and the search goes on as for it. With no closing quote (unterminated, or longer than `valueLimit`, multi-line ones included) the value fails
      closed whatever it is, a kept word included (`password="Bearer`): the range `[start, length)` is output unless it
      is empty or an `isPlaceholderValue`, and **the scan of this rule stops** (`start` is `from + 2` for a triple
      quote).
   c. **Bracketed.** The value is not quoted, the unit at `from` is in `openChar` and `from >= covered`. Let `d` be 0
      and scan from `from` to `from + valueLimit` (exclusive): a `"` outside a string opens a string, a `"` inside one
      closes it, a `\` inside a string skips the unit after it, a `openChar` unit outside a string makes `d` one
      larger, a `closeChar` unit outside a string makes it one smaller; the value ends after the unit that makes `d`
      0 (`{"a": ["b"]}`, `[x,hunter2]`). Brackets of different kinds are not matched with each other. The range is
      `[from, max(end, r))`, where `r` is the end of the unquoted run of 2e from the same start (so everything the plain
      run took stays inside, `[REDACTED]=x` included). `covered` becomes the end of the range. A bracket or string
      that is not closed before the limit (an unclosed `token=[`, or a close beyond `valueLimit`) ends at the end of
      its line instead: `end` is the first `breakChar` unit at or after `from`, or the end of the text, and the range is
      `[from, max(end, r))`, never less than the plain run. The scan goes on after the range, so later lines are
      read normally (`token=[` followed by 3,000 log lines masks the first line only).
   d. **Block scalar.** The value is not quoted, the separator is a `:` that is not followed by `=`, `from >= covered`,
      and the unit at `from` is in `blockChar`. The **header** is that unit, at most two units of `markChar`, then any
      `indentChar` units, then a unit in `breakChar` (YAML `|`, `>`, `|-`, `>+`, `|2`); with another header there is no
      block scalar and 2e applies. The **key indent** is the number of `indentChar` units at the start of the line that
      holds the key (from the unit after the last `breakChar` unit before the key to the first other unit). The lines
      after the header are read in order: a line with no unit but `indentChar` units is blank and belongs to the block; a
      line with more leading `indentChar` units than the key indent is a block line (its end is the unit before the
      next `breakChar` unit or the end of the text); any other line ends the block. The value ends at the end of the
      last block line that is not blank; with none there is no block scalar and 2e applies. The range is `[from, end)`,
      so the header unit is hidden too, the indentation of the lines stays hidden with them, and the next line that is
      less indented (`next: kept`) stays. `covered` becomes `end`.
   e. **Unquoted.** The guarded run (5.1) of `plainChar` / `escapeStop` from `from`, unbounded; since the spaces of
      `label` are `HSPACE`, it never starts after a line break (`secrets:\n  api_key: x` has no value under `secrets`). An
      empty run gives no range and the search restarts at `ms + 1`. The range of an unquoted value is cut at the next `&`
      when its label is inside a URL query (`labelStart` 5.2 from the start of the key, `trimQueryValue` 5.3). **The end
      of a run is the same from every start inside it**, and so is the next `&`, so an implementation measures a run once
      and remembers the next `&` (a text of many pairs inside one long run, such as `?token=` repeated, is then linear); a
      run measured again at every pair is quadratic and not conforming. The cut at `&` also applies to the run of 2c.
3. **Kept.** A value of at most `keptMaxLength` units that is not bracketed (2c) is **kept** (no range, the search continues at `from`) when it is
   empty, an `isPlaceholderValue`, a **stand-in** (`isTrivialValue` or `isDocPlaceholder`, 5.5; `isTrivialValue` counts
   only for a value of at least `standInMinLength` units, so a single `x` or `*` is a value), a **status word**
   (`lower(trim(value))` is in `rules.json`'s shared `statusWords`: `expired`, `required`, `failed`, `missing`, `invalid`, `true`, `false`,
   `null`, `none`), a **scheme word** (in `schemeWords`: `bearer`, `basic`, `digest`) when the key, lower-cased without
   `-` and `_`, is in `schemeKeys` (`authorization`, `proxyauthorization`, `auth`: an authorization scheme whose credential
   the `auth-header` rule finds; `password=Bearer` is a value), or, when `verdict` is `string`, made only of units of
   `digitClass` (`max_tokens: 5`, `tokenCount: 5` stay). **A value longer than `keptMaxLength` is never kept**: the tests
   above would otherwise cost the whole run at every pair, and no stand-in or status word is that long. A kept value
   changes nothing the old rules do: the quoted and unquoted pair rules still redact `password: required`.
   A `string` verdict is a plural or a count word (`tokens`, `max_tokens`), an `any` verdict is a singular key
   (`password`, `token`, `otp`, `DB_PASS`, `signing_key`).
4. Otherwise output the range. After a quoted value the search restarts at the closing quote; after an unquoted value,
   a bracketed value or a block scalar at `from`, the start of the value, so that a pair inside the value
   (`auth: password: hunter2`, `Cookie: secret="x"`) is found too: its own range is inside or next to the outer one and
   the merge unions them. Three quoted shapes restart earlier so that a pair inside them is found as before: a
   triple-quoted string and a value read from the next line restart at `from` of step 2 (the end of the label), and a
   value that the doubled-quote rule made longer restarts at the closing quote the rule without it would have found.
   Every range of a bracketed value, block scalar, triple quote or doubled quote contains the range the old shape of
   the value (the plain run, or the quoted value up to its first closing quote) had, so none of these shapes can show
   a unit that an earlier version of `key-pairs` hid.

Localized password names (section 6) are recognized by strict `key-pairs`. Locate the key as above using
`keyChar`, which includes the supported Latin/Cyrillic characters and combining marks. Try the alias lookup only
if the initial key token, normalized as in section 6, equals the last component of an alias split on ASCII
space, `'`, or `’`. If the closing quote has any immediately preceding backslashes, skip the alias lookup.
Otherwise, for a quoted key, look left to the nearest identical quote, stopping at a line break or after
`keyMax` content units. Compare all the content between the quotes, never a suffix of it. For an unquoted key,
try starts from the initial token start back through `keyMax` units before the key end. A start must be at the
start of text or preceded by a unit outside `keyChar` that is neither `'` nor `’`. Take the longest exact
normalized alias; internal spaces and apostrophes must match. If alias lookup fails, do not classify the
initial token as an alias on its own. This lookback leaves the scanned text and its offsets unchanged.

### 4.19 The `pii` group and `email`

The opt-in group of section 9.5: the rules of `pii`, run after the rules of the mode, in this order: `email`, `iban`,
`card`, `phone`, `ip`, `otp`, `imei`, `mac`, `geo`, `address`, `dob`, `ssn` (the last six are 4.26 to 4.31, in
this order, so they never take a value an earlier rule has the same start for). Except for `iban` (4.24), they are `regex` rules with the filters of 4.1. Their hits
use those ids in placeholders and go into the same merge as the secret rules:
where a PII range touches a secret range the group keeps the id of the earlier start (so `https://u:pass@host.example`
with the option on becomes `https://u:[REDACTED:url-credentials]`, the host included: the email rule covers
`pass@host.example`).

`email`: the standard is the WHATWG "valid e-mail address" (html.spec.whatwg.org/multipage/input.html), narrowed to
what prose carries. A local part of 1 to 64 units of `[A-Za-z0-9._%+-]`, `@`, a host of units of `[A-Za-z0-9.-]` (1 to
253), a last label of 2 to 24 ASCII letters and a word boundary. The last label is not a **file extension**
(`ignoreSuffixes`, a list of lower-case suffixes such as `.png`, `.json`, `.ts`): `icon@2x.png` stays. A host with no
letters-only last label (`react@18.2.0`, `pkg@1.2.3`) and a host without a dot (`user@localhost`) do not match.

### 4.20 `phone`

The standard is ITU-T E.164 for numbers with a `+` (country code and national number, at most 15 digits), plus the
North American Numbering Plan (NANP) and the common grouped national forms. The following `regex` rules
also consume an immediately following numeric `ext`, `ext.` or `x` extension:

1. `+` and 8 to 15 digits, each digit optionally preceded by one of ` `, `.`, `(`, `)`, `-`, and a word boundary
   (`+44 20 7946 0958`, `+33.1.99.00.12.34`, `+493023125123`). A run of more than 15 digits **without separators** is not a
   number (`+12345678901234567890`: the word boundary after the 15th digit fails); with separators the first 15 digits
   are a number (`+1 2 3 4 ... 7` gives `[REDACTED:phone] 6 7`), because the pattern cannot count digits beyond its limit.
2. NANP with the area code in parentheses, optional `+1` first: `(415) 555-0123`, `+1 (415) 555-0123`.
3. NANP with separators: three, three and four digits separated by one of ` `, `.`, `-`, optional `+1` or `1` first:
   `415-555-0123`, `1-415-555-0123`.
4. National form with the trunk prefix `0`: `0`, 2 to 4 digits, then groups of 3 to 4 and 3 to 4 digits
   (`020 7946 0958`).
5. National form in pairs: `0`, one digit, then four groups of two digits (`01 99 00 12 34`).
6. An international prefix may precede a parenthesized trunk or area group (`+49 (0)30`, `+41 (44)`).
   International groups can also be separated by two spaces.

The five original patterns (1–5) scan without extensions, independently of the extension-aware entries. If an
extension-aware match overlaps a second phone number, both ranges are merged (section 7), so the tail of the
second number does not remain visible.

Three additional entries scan before the five original patterns:

- International `00`, a nonzero digit, and 7–14 more digits. A single space, dot or hyphen may precede
  each of the additional digits; the `00` and first digit must be contiguous. This checks the E.164 length,
  not country-code allocation. The optional `PHONE_EXT` applies.
- German landline: `030`, `040`, `069`, `089`, or a regional prefix of 4–5 digits (the explicit alternatives
  in the rule), a single space or hyphen,
  then 6–9 contiguous subscriber digits starting nonzero. This is a conservative shape, not an area-code registry.
- German mobile: `015` and one digit, or `016`/`017` and one digit, a single space or hyphen, then 7–8 contiguous
  subscriber digits. Both German entries also accept `PHONE_EXT`.

These three entries use `numericEdges: run` and the preceding-word exclusions in `rules.json` (`order`, `invoice`,
`version`, `build`, `timestamp`, `port`). The international `00` entry also excludes the explicit labels
`device id` and `device ids` (`ignoreAfterLabels`, 4.1); the label must precede the candidate directly, not just
the first item in a list. Dates, times and
versions such as `2026-11-19 10:00:59` and `v0.3.0` are not new phone forms.

A **labelled compact number** has no separators and a label in front: the macro `PHONE_LABEL` (`phone number`,
`mobile number`, `phone no`, `phone`, `telephone`, `mobile`, `cell`, `tel`, `handy`, `mobil`, `telefon`, `call`, either
case of the ASCII letters), an optional `.`, then 1 to 4 units of horizontal whitespace, `:` or `=`, then 7 to 15 ASCII
digits (the national number, with or without a leading `0`) and a word boundary, with the optional `PHONE_EXT`. The
range is capture group 1 and uses `numericEdges: code` (5.9). The same digits without a label stay (`created
1733600000`, `build 4155550123`, `id: 4155550123`), and so does a labelled value that is not 7 to 15 digits (`phone:
2026-12-08`).

### 4.21 `ip`

The range is the address only (a port stays: `192.0.2.123:8080` gives `[REDACTED:ip]:8080`).

1. **IPv4**, RFC 791 dotted quad: four decimal octets 0 to 255 without leading zeros between word
   boundaries, and `ignoreAfterWords` `v`, `version`, `build`, `android`, `ios`, `firmware`, `sdk`, `os`, `kernel` with `afterGapClass` of whitespace, `:` and
   `=`: a version context keeps the text (`version 1.2.3.4`, `android 14.0.0.1`). `v1.2.3.4` has no word boundary and
   `999.1.1.1` no octet, so neither matches. The IPv4 wildcard bind address `0.0.0.0` stays.
2. **IPv6, bare**: a run of 4 to 45 units of `[0-9A-Fa-f:]` that ends with a hexadecimal digit or with `::`, whose
   neighbours are not part of something longer (`ignoreBeforeClass` `[0-9A-Za-z_:]`, `ignoreAfterClass` `[0-9A-Za-z_]`: a
   colon before the run is part of it, so `::ffff:abcd:1234` and `2001:db8:1::` are whole), and that passes the check
   `ipv6` (5.8) with at least 3 colons (`2001:db8::1`). This entry does not match a run with fewer colons (`fe80::1`) or a
   run that is not an address (`std::vector` has a word unit before its `d`; the MAC address `aa:bb:cc:dd:ee:ff` has six
   groups and no `::`).
3. **IPv6 in brackets**: `[` , 2 to 45 units of `[0-9A-Fa-f:]` as `group` 1, `]`: the check `ipv6` with at least 2 colons
   (`[fdab::cafe]:8080`, `[::1]`); the brackets and the port stay.
4. **Bare unique-local IPv6**: for `fc00::/7`, permit two colons as in `fdab::` and `fdab::cafe`.
   Validate the complete candidate and reject pieces of identifiers or bracketed addresses.

5. **IPv6 with a zone**: the separate entry before IPv4 requires `::` or a word boundary and 1–4 hex digits
   followed by `:`; then up to 38 hex/colon units, `%`, and 1–64 zone units (ASCII letters, digits, `_`, `~`, `-`, and `.` only between other zone units). The `ipv6-zone` check splits at the first
   `%` and validates the address part using `ipv6` with `minColons: 2`. The zone is included verbatim (also URI `%25`
   spelling, without percent decoding); brackets and a following `:port` stay. The entry rejects pieces of larger
   identifiers according to its edge classes. An IPv4 tail (`::ffff:1.2.3.4`) is still not part of IPv6; the IPv4
   entry may find the dotted quad.

The IPv6 standards are RFC 4291 section 2.2 (text forms), RFC 5952, and RFC 4007 (zone IDs).

### 4.22 `otp`

The standards are RFC 4226 and RFC 6238 (codes of 6 to 8 digits). The range is capture group 1; the noun stays.
The original four entries:

1. **An explicit noun**, 4 to 8 digits: the macro `OTP_NOUN` (`OTP`, `OTP code`, `passcode`, `verification code`,
   `security code`, `confirmation code`, `auth code`, `authentication code`, `login code`, `MFA code`, `2FA code`,
   `SMS code`, `one-time password`, `one-time code`, `Bestätigungscode`, `Verifizierungscode`, `Sicherheitscode`,
   `Einmalpasswort`, `code de vérification`, `code de sécurité`, `code de confirmation`, matched with either case of the ASCII
   letters only (`BESTÄTIGUNGSCODE` with a capital `Ä` is not matched), after a word boundary) or the macro `OTP_NOUN_CJK` (`验证码`, `驗證碼`, `校验码`, `动态码`, `認証コード`, `確認コード`,
   `認証番号`, `確認番号`, `ワンタイムパスワード`), then the macro `OTP_JOIN`: up to three units of whitespace, `:`, `=` or `：`,
   optionally one of `ist`, `is`, `est`, `lautet`, `为`, `是`, `は` and up to three more separator units.
2. **Grouped digits**, after an explicit noun or bare `2FA`, with the same join or `was`: two groups of three digits
   separated by a space or hyphen (`verification code: 482 913`). Reject a match followed by a digit or hyphen.
3. **Additional compact forms**, 4 to 8 digits after an explicit noun joined by `was`, or after bare `2FA` with
   either join. Reject a match followed by a digit or hyphen, so `OTP was 2026-2027` and `2FA: 2026-2027` stay.
4. **The bare noun `code`**, 6 to 8 digits with either join (`your code is 123456`; `your code is 4821` stays), unless the word before it
   (4.1) is `error`, `exit`, `status`, `response`, `postal`, `zip`, `area`, `country`, `invoice`, `order`,
   `promo`, `version` or `model`
   (`ignoreAfterWords`, `afterGapClass` whitespace), or it follows `http error` (`ignoreAfterLabels`). For example,
   `HTTP error: Code: 482913`, `Invoice code: 482913` and `Order code: 482913` stay.

The additional entries use `numericEdges: code` (5.9) and the literal bounded contexts in `rules.json`:

- `Your code:` (the colon is required for 4–5 digits), or `code` after a listed brand, with optional `Your`.
  The brand entry uses the existing join. Spanish `código de verificación` accepts `es` in its join.
- Bare `Code:` may precede 4–8 uppercase ASCII letters/digits, with at least two of each. Letter prefixes
  followed only by digits, such as `ERR42` or `ARM64`, stay visible. The preceding labels `error`, `exception`
  and `fehler` also suppress this rule, even
  when separated from `Code:` by a colon (`ignoreAfterLabels`, 4.1). The prior-word denylist
  excludes error/status, postal/area, order/invoice, promo/version/model labels, and weak prose contexts such as
  `see code` and `source code`. The promo/version/model exclusions also apply to bare numeric codes, not explicit OTP labels.
- An explicit OTP label and join followed by an existing standard/legacy marker may have a code glued to the
  marker. Only the trailing code is masked. The marker form caps the id at 128 units and its optional suffix at 4.
- A code before `is your` + explicit noun (with optional listed brand), or `is your` + listed brand + `code`;
  the statically listed German, French, and Spanish equivalents also work. This entry includes an optional
  `G-` or `g-` in the capture; an SMS marker such as `<#> ` is outside the match and stays visible.
  `Use <code> to sign in` is a separate explicit instruction form; the service need not be named.

Unless noted otherwise, extended codes are 4–8 digits or two three-digit groups joined by one space or hyphen.
All matches end on a word boundary on their value or following phrase. All OTP entries exclude calendar-shaped numbers (5.9).
Bare digits and ordinary error/status
codes are not OTPs. A code under a parsed `otp` key is the key rule's business, with or without `pii` (section 6).

### 4.23 `card`

A bare candidate has 13–19 ASCII digits, starts with `[2-6]`, and may have one group separator between digits: the
macro `GROUP_SEP` (ASCII space, U+00A0, U+202F, `.` or `-`).

**Trimming (`trimGroups`).** A candidate can swallow digits that belong to the text around a card (`card
4111111111111111 1 USD`: the pattern takes ` 1` too, the 17 digits fail Luhn). When a candidate passes every filter but
`check` and fails the check, the rule tries its parts: the ranges that start at the candidate start or right after a
separator unit (`separatorClass`) inside it and end at the candidate end or right before one, except the whole
candidate. A part counts when its first unit is in `leadClass`, it holds `minDigits` to `maxDigits` digits (13 to 19,
the separators do not count) and it passes `check`. The part with the most digits wins, the leftmost on a tie, and it is
the only hit of that candidate. The other filters are not applied to the part: the candidate passed them, and the cut
sits on a separator. The text around the part stays (`card [REDACTED:card] 1 USD`, `2 [REDACTED:card]`).
The lead-digit restriction avoids treating some timestamps and identifiers as cards; it does not validate issuers.
Use `numericEdges: run`, the preceding-word exclusions (including `imei`, `id` and `trace`), and the `luhn`
check (5.9). Only the candidate is masked. Card numbers are financial PII, so this is opt-in like other bare identifiers.

### 4.24 `iban`

Use the ISO 13616 country lengths pinned in `algorithms.json` (`ibanLengths`; codes and lengths from the
[IBAN registry](https://www.swift.com/standards/data-standards/iban-international-bank-account-number) as of May 2026).
Scan the `iban` rule's four-unit lead: ASCII word boundary, two ASCII letters and two
ASCII digits. The unit before the lead cannot be `-` or `.`. Uppercase the two ASCII letters to look up the exact
compact length `n`; if there is none, skip this lead. If the next unit is in the rule's `groupClass` (the macro
`GROUP_SEP`: ASCII space, U+00A0, U+202F, `.` or `-`), require exactly one of that same separator before each successive group of four alphanumeric units (the final group may be
shorter, according to `n`).
Otherwise consume `n - 4` contiguous ASCII alphanumeric units. Require end of text or a unit outside `[A-Za-z0-9_]` after
the last unit. After each lead, resume immediately after its four units, regardless of checksum: a valid IBAN
can start inside another shaped range, even one that is also valid. Merge overlapping valid hits (section 7).
These are bounded reads (at most 34 alphanumerics plus seven separators before the
last group, or eight with a one/two-unit final group). Uppercase ASCII letters and remove the grouping separators;
move the first four compact units to the end. Feed digits as themselves and letters `A`–`Z` as `10`–`35` (two
base-10 digits) into a running mod-97 remainder, initially zero. Report an `iban` hit for the full range only
when the original two check digits are in `02`–`98` and the remainder is 1. This does not validate national BBANs.

Only a range that passes mod-97 excludes overlapping `phone` and `card` hits, and only in the **PII rule group**,
before merging: scan phone and card rules separately in the nonempty text segments outside the `iban` hits, as if
each segment were its own text; translate ranges back to the original offsets. In particular, digits at the end of a
valid IBAN do not count as part of the numeric run following it. The numeric guard still applies within each
segment. An IBAN-shaped range with a bad checksum is no `iban` hit and excludes nothing: its digits keep the `phone`
and `card` hits of 0.4.1 (`DE89 3704 0044 0532 0130 01` gives `DE89 3704 [REDACTED:phone] 01`).

### 4.25 `mnemonic`

A mnemonic is a credential, not ordinary PII; both entries of this rule run in the standard tier in both modes.
First scan `label` left to right with its `ignoreBeforeClass` guard. The complete bare or quoted label
(`mnemonic`, `mnemonic phrase`, `recovery phrase`, `seed phrase`, or `seed`) is ASCII-case-insensitive.
Two-word labels admit a single space, underscore, hyphen or no separator (`seedPhrase`, `seed_phrase`,
`seed-phrase`). After the label, match horizontal space, `=>`, `:=`, `:` or `=`, further horizontal space,
and an optional opening single/double quote. The value starts after the match. A label immediately after `?` or
`&` is in query context; do not cross the next `&` or `#` in that context. The line ends at CR/LF/U+2028/U+2029.
Hits of a rule with the field `weak` (a boolean of `regex` rules, default false; the prose rules of 4.10 item 6) are
not selected ranges for this purpose: they neither interrupt a word run nor end a keyed value, and the
section 7 merge still unions them with the mnemonic hits.
Preserve contiguous placeholders at the start; right after them, a mark that ends a sentence as above
(`.`, `!` or `?`, then the limit or space and a non-BIP39 word) ends the value with no keyed hit, so redacted
output stays stable. For `seed` alone, also skip
selected ranges that begin at the current value start and end on the same line. After skipping, reject immediately at `,`, `}`, `]`, `;` or
end of text. Other rules still win overlapping hits as in section 7. Spaces before the first masked word
are not included, even when they separate it from a selected range.

Plain separators are space, tab, comma, semicolon and the literal escapes `\t`, `\n`, `\r`.
A word is a maximal run of pinned Unicode letters, with ASCII apostrophes only between letters.
Look up whole words in `mnemonic.words` after spec case fold.

1. **Keyed value.** Mask the whole first ordinary value, even if it begins with a BIP39 word.
   Stop before structural gaps (`" ' \ [ ] ( ) { }`), comma, semicolon, a following assignment,
   or the line/query limit. The first bare atom can contain `:` or `=` (for example a URL).
   Preserve terminal punctuation after a bare BIP39 phrase. Sentence end: when the value starts with a
   run of BIP39 words (space or tab between words) whose count is in `mnemonic.counts`, followed by `.`,
   `!` or `?`, the value ends after the run's last word if the mark is followed by the limit, or by horizontal
   space and a word whose first letter run (up to an apostrophe) is not a BIP39 word, after spec case fold
   (`mnemonic: <12 words>. Reply with just the word ok.` keeps its sentence). Otherwise the end
   rule above applies. For a confirmed initial keyed
   quote, mask all nonblank content without the delimiters or trailing backslash run. If that
   value is empty, emit no keyed hit but still run the extension from there. In validated JSON,
   a captured closing quote is not a value opener. Keep bare numeric, object, boolean and
   null values of JSON-shaped mnemonic keys. Exact `seed` still requires three accepted
   BIP39 words total, counting words in the first quoted value and in the extension.
2. **Extension.** From the end of the first value, or from the value start for a wrapped list,
   skip plain separators and `" ' \ [ ] ( ) { }`. Accept BIP39 words one at a time; stop at
   the first nonword, unsupported continuation, placeholder, following key, or line/query limit.
   Do not pair quotes or roll back words. Stop at lowercase `true`/`false` only if the whole
   input is valid JSON and the shared JSON token scanner (§9.1) identifies the word as a bare
   boolean literal. In JSON strings or non-JSON text, test these words for BIP39 membership
   like any other word.
3. **Following keys win.** After a word, skip only space, tab, CR/LF/U+2028/U+2029, `"`, `'`, `\`,
   `]`, `.`, `!`, `?`; stop before the word if `:` or `=` follows. Do not skip field-separating
   commas. In validated JSON, recognize following keys structurally: the complete string token
   followed by JSON whitespace and `:` is a key, including escaped quotes and literal U+2028.
   In raw text, stop before a recognized attached compound key or quoted key followed by an
   assignment. Bound heuristic lookahead or cache inspected suffixes so total work is linear.
4. **Output.** Merge adjacent accepted ranges only across plain separators. Preserve every
   structural gap. Resume at the last masked range or at the end of the label match if no hit.
   Cache line/query bounds and blank selected/keyed ranges before detecting unlabelled runs.
5. **JSON bound.** In validated JSON, the scan of a label ends where the value that holds the label
   ends. A label inside a string ends at that string's content, so the next array item or member is
   never reached (`["mnemonic:","address"]` and `[{"mnemonic":"pipe"},"address"]` keep `"address"`).
   A label that is a quoted JSON key owns the whole value after the colon: a string through its closing
   quote, an array or object through its closing bracket. Quotes and brackets inside that value stay gaps.

The strict generic `key-pairs` entry leaves these exact mnemonic labels to this rule.

Then use `pattern` to tokenize maximal ASCII identifier runs, treating units covered by keyed mnemonic hits or
other selected hits as neither token nor gap units. A token qualifies when its ASCII-lowercased form
is in `algorithms.json` → `mnemonic.words`, the BIP39 English wordlist. Adjacent qualifying tokens separated by
one or more `gapClass` units (space or tab, never a line break) form a run. For each **maximal** run whose count
is one of `mnemonic.counts` (12, 15, 18, 21, 24), report the whole run even if its checksum is invalid. For a run
whose count is not supported but exceeds the shortest supported length, evaluate every contiguous window of
each supported length that fits. For a window of `n` words, concatenate their zero-based wordlist indices as
11-bit unsigned integers, most significant bit first. The first `11*n - n/3` bits are entropy bytes, and the
last `n/3` bits must equal the first `n/3` bits of SHA-256 of those entropy bytes. Emit only checksum-valid
windows, from the first token start to the last token end, without surrounding punctuation or space. There are
at most five bounded windows per word, so the scan is linear. Keep keyed hits first on equal starts and otherwise
use the usual merge (section 7). The unconditional labels use the ordinary parsed JSON key verdict (section 6),
which propagates into array items. The exact ASCII-case-insensitive `seed` key gets a string-only verdict when
its string value starts with at least three complete BIP39 tokens, after optional space, tab or line ends and
with `MNEMONIC_LIST_GAP` or line ends between tokens. Quotes and brackets are gaps, not paired items.

### 4.26 `imei`

The standard is 3GPP TS 23.003 section 6.2: an IMEI is 15 decimal digits, an 8-digit type allocation code, a 6-digit
serial number and a Luhn check digit. Both entries are `regex` rules and run in the `pii` group after `ip` and `otp`
(4.19). A value that the earlier `card` rule (4.23) also accepts keeps the id of the earlier rule (section 7: equal
starts keep the first rule's id), so a bare Luhn-valid number with a leading digit 2 to 6 is `card`; the `card` rule
skips a number right after the word `imei`, which is why `IMEI: 490154203237518` is `imei`.

**Label join** (macro `PII_JOIN`, shared by 4.26, 4.30 and 4.31): an optional quote (with any run of backslashes before
it, so the escaped quotes of a JSON string work), up to three spaces or tabs, an optional `:` or `=`, up to three spaces
or tabs, an optional quote. A label is matched with either case of the ASCII letters, after a word boundary.

1. **15 digits**: compact (`490154203237518`) or grouped 2-6-6-1 with one kind of separator, a hyphen or a space
   (`49-015420-323751-8`, `49 015420 323751 8`), between word boundaries, with the `luhn` check (5.9; separators do not
   count), `numericEdges: run`, and the preceding-word exclusions `order`, `invoice`, `version`, `build`, `timestamp`,
   `port` and `trace` and the label `invoice number` (`ignoreAfterWords`, `ignoreAfterLabels`, 4.1). The word `id` is
   not excluded: `device id: 868329040578902` is masked. Only the number is masked.
2. **14 digits after a label**: the label `IMEI` or `IMEI number`, the label join, then exactly 14 digits (type allocation
   code and serial number, as printed without the check digit) and a word boundary, with `numericEdges: run`. No check
   digit exists, so no Luhn test runs. The range is the 14 digits.

A 15-digit number that fails Luhn, a 13- or 16-digit number and a 14-digit number without the label stay.

### 4.27 `mac`

The standard is IEEE 802 (EUI-48) in its textual forms: six pairs of hexadecimal digits separated by one kind of
separator, `:` or `-` (`aa:bb:cc:dd:ee:ff`, `00-1A-2B-3C-4D-5E`), and the Cisco form of three groups of four digits
separated by `.` (`001a.2b3c.4d5e`). Digits are hexadecimal in either case. The pattern reads a whole chain between
word boundaries: pairs separated by `:` (or by `-`), at least six, or groups of four separated by `.`, at least three.
The check `mac` (5.9) accepts the chain only when it holds exactly 12 hexadecimal digits and rejects the all-zero and
the all-`f` broadcast address (`00:00:00:00:00:00`, `FF-FF-FF-FF-FF-FF`, `ffff.ffff.ffff`). A longer chain
(`aa:bb:cc:dd:ee:ff:00`, EUI-64, a 16-pair fingerprint, `001a.2b3c.4d5e.6f70`) is no MAC address and stays whole.
The word before the match is not `version` or `build`. Only the address is masked, and a number column after it does
not matter (`bssid aa:bb:cc:dd:ee:ff 2412 -55`). Six groups with `:` are not an IPv6 address (4.21), so `ip` does not
claim them.

### 4.28 `geo`

The standard is ISO 6709 decimal degrees. One match is a latitude and a longitude, each an optional `-`, an integer
part, `.` and at least 4 decimals, separated by `,` with up to two spaces or tabs on either side. The latitude is 0 to
89 (`-89`) with any decimals, or exactly `90.` followed by zeros only; the longitude is 0 to 179 with any decimals, or
exactly `180.` followed by zeros only. At least one of the two values has an integer part of 1 or more (or is an
extreme): `0.5000, 0.2500` (a tap position, a ratio) stays, `-0.1870, 5.6037` and `5.6037, -0.1870` match. The sign of
the extremes is optional. The range is the whole pair. The unit before the match is not in `[0-9A-Za-z_.]` and the
unit after it is not in `[0-9A-Za-z_]` (`ignoreBeforeClass`, `ignoreAfterClass`, 4.1). A pair with fewer than four
decimals on either side (`52.5, 13.4`, `52.520008, 13.40`) and a value out of range (`91.123456, 10.123456`) stay.
There is no label, so any such pair in prose, a CSV row or a number list is masked.

### 4.29 `address`

A postal address is masked only after a label; free-form addresses are out of scope. Five `regex` entries share the
head and differ in the quote of the value. The head is a word boundary, a label, an optional quote (with backslashes
before it), up to three spaces or tabs, `:` or `=`, and up to three spaces or tabs. Labels are `address`, `street`,
`Adresse`, `Anschrift`, `home address`, `shipping address`, `street address` and `billing address`, either case of
the ASCII letters; the words of a two-word label are joined by one space, `_` or `-` (`home_address`). The word before
the label is read with the gap `[ \t_-]` (`afterGapClass`, 4.1), so `mac-address`, `ip_address` and `email address` have
the word `mac`, `ip` and `email`. When that word is `ip`, `bind`, `server`, `listen`, `host`, `remote`, `local`, `mac`,
`email`, `mail` (of `e-mail`), `wallet`, `memory` or `base`, the rule does not fire (`ignoreAfterWords`): those values
are no postal addresses, and what they hold is masked by its own rule (`ip`, `email`) or stays (`server address:
0.0.0.0`, `mac-address: 00:00:00:00:00:00`). A label glued to a word (`ipaddress`) has no word boundary and is not a
label.

The value is capture group 1, not a placeholder (`dropPlaceholder`), with no length limit. A line ends at CR, LF,
U+2028 or U+2029. The value runs to its terminator:

1. **Double-quoted**, opener `"`: one or more units that are not `"`, a backslash or a line end, or a backslash and the
   unit after it (an escaped quote stays inside), up to the closing unescaped `"` or the end of the line. An opener
   preceded by backslashes (the escaped quotes of a JSON string) ends at the next backslash-quote instead: a backslash
   and any unit but `"` belong to the value.
2. **Single-quoted**: the same with `'`.
3. **Unquoted**: the first unit is not a quote, backslash, space, tab or line end; the value runs to the end of the
   line (apostrophes and quotes belong to it).

An unterminated quote masks to the end of the line. All patterns are linear (a unit is read once). So
`address: 12 Main St, Springfield` masks to the end of the line, `{"address": "5 O'Connell St", "city": "x"}` stops at
the closing quote and `address: "5 \"Rose\" Street"` keeps the escaped quotes inside. A seed phrase after the label is
masked whole as `address` (the mnemonic scan treats the address range as a boundary, 4.25). The rule over-redacts by
design where the label is a programming word not in the list (`address: 0x7ffe0000` after `entry`). Where `email` or
`ip` finds a range that starts at the same unit, the earlier rule keeps the id and the union is masked.

### 4.30 `dob`

A date of birth is masked only after a label: `date of birth`, `dob`, `birthday`, `born on`, `Geburtsdatum` (the words
of a label joined by one space, `_` or `-`) or `geb.`, then the label join (4.26) and a date. The range is the date.
The character after it is not a digit (`ignoreAfterClass`), so `1990-05-12T00:00:00Z` masks the date and keeps the time.
Three entries cover the forms:

1. **Year first**: a year 1900 to 2099, a month 01 to 12 and a day 01 to 31, separated by `-`, `/` or `.`
   (`1990-05-12`).
2. **Numeric day and month first**: day (1 to 31) and month (1 to 12), or month and day, then a year 1900 to 2099,
   separated by `-`, `/` or `.` (`12.03.1990`, `03/12/1990`, `01/02/1985`). The text does not decide between the two
   orders.
3. **English month names**: a day, a month name and a year separated by spaces or hyphens (`12 Mar 1990`,
   `12-March-1990`), or a month name, a day and a year, each after a single space (`March 12, 1990`). Month names are the full English names and
   the abbreviations `jan`, `feb`, `mar`, `apr`, `jun`, `jul`, `aug`, `sep`, `oct`, `nov`, `dec`, with an optional `.`
   and an optional `,` after the day.

A year alone (`born in 1990`), a date without a label (`released on 2026-12-08`) and a label followed by other words
(`birthday party 12.03.1990`) stay. Two-digit years, month names of other languages and compact `19900512` are not
dates for this rule.

### 4.31 `ssn`

The standard is the format of the US Social Security Administration: area, group and serial number. Two entries:

1. **Dashed `AAA-GG-SSSS`**: area 001 to 665 or 667 to 899 (so not 000, not 666 and not 9xx), group 01 to 99, serial 0001
   to 9999, between word boundaries, with `numericEdges: run` and the preceding-word exclusions `order`, `invoice`,
   `version`, `build`, `timestamp`, `port` and `trace`. The range is the whole number. `123-45-6789-12` stays.
2. **Nine digits after a label**: `SSN` or `Social Security Number`, the label join (4.26), exactly nine digits and a
   word boundary, with `numericEdges: run`. The area, group and serial are not checked here. The range is the nine
   digits. Nine digits without the label stay.

## 5. Shared algorithms

### 5.1 Guarded run

`guardedRunEnd(from, plainChar, escapeStop, max)`: starting at `i = from`, while `i < length` and `i -
from < max`: the unit `u = text[i]` extends the run when it is in `plainChar`, or when `u` is `\` and
the next unit exists and is **not** in `escapeStop` or does not exist (a backslash that does not begin
an escape such as `\"` or `\\`). Otherwise stop. Return `i`. (`plainChar` never contains `\`.) Linear.

### 5.2 `labelStart(k)`

Start of the identifier that holds the keyword at `k`: `s = k`; while `s > 0` and `k - s < labelLookback`
(64) and `text[s-1]` is in `identChar`: `s -= 1`. Return `s`.

### 5.3 `trimQueryValue(label, [a, b))`

Inside a URL query a value ends at the next `&`. If `text[label - 1]` is not `?` and not `&` (or `label
== 0`), return `[a, b)`. Otherwise let `i` be the first index in `[a, b)` of `&`; if there is one, return `[a, i)`; else `[a, b)`.
**The search stays inside the value range**: looking for the next `&` to the end of the text (and only then
comparing with `b`) gives the same result but is quadratic on `?token=` repeated.

### 5.4 Value evidence

`hasValueEvidence(raw)`, parameters `evidence` of `algorithms.json`:

1. `u` = `raw` without one leading and one trailing quote unit (a unit in `quoteChars`, `'` and `"`),
   each removed independently (a lone quote unit gives the empty string).
2. If `u` is a whole placeholder (section 7: the anchored placeholder grammar matches all of `u`),
   return false.
3. If `isTrivialValue(u)` return false.
4. Count how many of the four classes `[a-z]`, `[A-Z]`, `[0-9]`, `[^A-Za-z0-9]` occur in `u` (each class
   counts once; the last one is any unit that is not an ASCII letter or digit). If the count is at
   least `minClasses` (3), return true.
5. Return `entropy(u) >= entropyThreshold` (3.4).

**entropy(u)**, exact steps (the reference is the TypeScript code, run on Node):

1. `n` = the length of `u` in UTF-16 **units**. If `n == 0` the entropy is 0.
2. Walk `u` by code point (a surrogate pair is one symbol; a lone surrogate is one symbol). Keep a count `c` per
   symbol in a map that remembers the order of **first occurrence** (insertion order; Go maps are unordered,
   keep a list).
3. `H = 0.0` (IEEE 754 double). For each symbol in first-occurrence order: `p = c / n` (a double division;
   `n` is the unit length, larger than the number of symbols when astral characters are present, so the
   probabilities do not sum to 1); `H = H - (p * log2(p))` (the product is rounded to a double, then the
   subtraction). The order matters: two orders of the same counts differ in the last digits.
4. The comparison is `H >= 3.4` in double arithmetic (`3.4` is the double nearest to 3.4).

`log2(p)` for `0 < p <= 1` is the **fdlibm `__ieee754_log2`** (FreeBSD `e_log2.c`), the function V8 uses for
`Math.log2`. Platform functions are not conforming unless they return the same double: JavaScriptCore (Bun)
and the common C libraries differ from V8 in the last bit for some arguments (measured: of the 20,099 values
`log2(c/n)` with `2 <= n <= 200`, 214 differ in the last digits between Node and Bun). An implementation MAY use its
platform `log2` only after checking it against this table, which is the Node output:

| `p` | `log2(p)` | `p` | `log2(p)` |
|---|---|---|---|
| 1/3 | -1.5849625007211563 | 1/22 | -4.459431618637297 |
| 1/7 | -2.807354922057604 | 7/44 | -2.652076696579693 |
| 2/9 | -2.1699250014423126 | 1/13 | -3.700439718141092 |
| 3/22 | -2.8744691179161412 | 1/10 | -3.321928094887362 |
| 5/13 | -1.3785116232537298 | 3/4 | -0.4150374992788438 |
| 3/17 | -2.502500340529183 | 11/29 | -1.398549376490275 |
| 1/1000003 | -19.931572897402805 | 17/19 | -0.1604646721932461 |

A decision is only at risk when `|H - 3.4|` is below about 1e-9. `vectors/entropy.json` holds values 1e-5 to
1e-4 on both sides of the threshold (with the same counts in different first-occurrence order) and values
whose entropy only comes out right when `n` is the unit length. Exactness inside the 1e-9 band is
specified by this section, not covered by vectors.

### 5.5 Trivial values and stand-ins

`isTrivialValue(raw)` (`trivial` in `algorithms.json`): `v = lower(trim(raw))`. True when `v` is in
`words` (`undefined`, `null`, `changeme`, `example`, `placeholder`, `password`, `secret`, `token`); or `v`
is non-empty and every unit equals one `maskChars` character (`x` or `*`, so `xxxx` and `****`); or `v`
has length at least 2, starts with the first and ends with the second of a `wrappers` pair (`<` `>`,
`{` `}`), and every unit between them is in `wrapperInner` (any unit that is not a line terminator:
U+000A, U+000D, U+2028, U+2029). (The wrapper test is the JavaScript `^<.*>$`: the test walks the **UTF-16 units** between the wrapper
characters, so an astral character (two units) or a lone surrogate is allowed inside, `<🔑>` is a stand-in.)

`isDocPlaceholder(raw)`: `v = lower(trim(raw))`. True when `v` starts with one of `prefixes`
(`your`, `my`, `the`, `replace`, `insert`, `example`, `dummy`, `sample`) followed by a unit in `separator`
(`_` or `-`), or ends with one of `suffixes` (`here`) preceded by a unit in `separator`. (`your_api_key_here`,
`REPLACE_ME_TOKEN`.)

### 5.6 Letter guard

`passesLetterGuard(text, i)` is the upstream lookbehind `(?<!\p{L})`: true when `i == 0` or the code point that
ends at `i` is not a letter. The code point before `i` is the pair `text[i-2], text[i-1]` when `text[i-1]` is a
low surrogate and `text[i-2]` a high surrogate (one astral code point), else the unit `text[i-1]` (a lone
surrogate is not a letter). A letter is a code point of `algorithms.json` `letters.ranges`: the Unicode 15.0.0
General Categories Lu, Ll, Lt, Lm and Lo as sorted, merged ranges `lo-hi` (hex, a single code point without a
dash) joined by `,`, generated by `tools/gen-letters.ts` from `UnicodeData.txt` 15.0.0 (SHA-256 pinned in the
generator). No language uses its own `\p{L}` (the runtimes differ in Unicode version); the table is the
definition. The generator reports the code points where a runtime's `\p{L}` differs from the table (Node 26,
Unicode 17: only code points added to Unicode after 15.0).

### 5.7 Base64 JSON check

`isBase64Json(s)` (the 1Password token, `check: base64-json`; `s` has only units of `[A-Za-z0-9+/=]`):

1. **Decode** (WHATWG forgiving base64): if `length(s)` is a multiple of 4 remove one or two trailing `=`; if
   `length mod 4 == 1` it fails; a unit outside `A-Za-z0-9+/` (an `=` left in the middle or at a length that is
   not a multiple of 4) fails. Every 6 bits give a byte; bits that do not fill a byte are dropped. Each byte is one
   unit (Latin-1; no UTF-8 decoding).
2. The bytes are **one JSON text** (ECMA-404: whitespace only space, tab, LF, CR; literals `true false null`;
   numbers `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`; strings with units from U+0020, the escapes `\" \\ \/
   \b \f \n \r \t` and `\uXXXX`; no trailing comma) whose top value is an **object or array**. The check is
   iterative (no depth limit): do not use a library parser.

### 5.8 The `ipv6` check

`isIpv6(text, minColons)` (the `check` `ipv6` of 4.1; `text` has only units of `[0-9A-Fa-f:]`): false when `text` has fewer
than `minColons` colons. Split `text` at the text `::` (non-overlapping, left to right). More than two parts: false. One
part (no `::`): true when it has exactly 7 colons and each of its 8 groups (the text between colons) is 1 to 4 hexadecimal
digits. Two parts: each side is empty (no groups) or a list of groups separated by `:`, every group 1 to 4 hexadecimal
digits (so `:::` or a leading single colon is false); true when the groups of both sides together are fewer than 8
(`::` stands for at least one group of zeros, RFC 4291).

### 5.9 Numeric candidate filters

- `luhn`: remove spaces and hyphens. Starting at the rightmost digit, add each digit, doubling every second
  digit and subtracting 9 from doubles over 9. The sum must be divisible by 10.
- `mac`: remove `:`, `-` and `.`. Accept the candidate when 12 digits are left and they are not all `0` and not all `f` or `F`.
- `otp-alphanumeric`: an uppercase alphanumeric candidate contains at least two ASCII letters and two ASCII digits, and does not match `^[A-Za-z]{2,}[0-9]+$`.
- `numericEdges: run`: before the **range**, reject a preceding `+`, `-`, or `.`, or a single ASCII space with
  an ASCII digit before it. After the range, reject any one of space, hyphen or dot followed immediately by a digit.
  When a phone match includes an extension, its range includes the extension for this guard.
- `ignoreDate`: for this test only, remove an initial `G-` or `g-` from the capture, if present. Any SMS marker
  outside the capture (such as `<#> `) is irrelevant. Reject if the resulting text is exactly `YYYYMMDD`, or
  if it is exactly `YYYY` and the six units immediately after the original capture are `-MM-DD`, `/MM/DD` or
  `.MM.DD`. `YYYY` is 1900–2099, `MM` is 01–12, and `DD` is 01–31 (no month/day interaction). This test
  does not alter the capture or its edges: a non-date OTP still masks the in-capture prefix.
- `numericEdges: code`: at either edge of the **capture** (not the whole context match), reject any adjacent
  `-`, `.`, `/` or `:` with an ASCII digit on the other side. Trailing punctuation not followed by a digit stays.

## 6. Key names

Which object keys name a secret. One predicate for every walker. Data: `keys.json`.

**Words of a key** `words(key)`: scan the key left to right; at each position try, in this order:

1. a run of capital letters `A-Z`; if the unit after the run is a lower-case letter `a-z` and the run
   has at least two capitals, the run without its last capital (that capital begins the next word);
   if the run has one capital and a lower-case letter follows, this alternative does not apply; if
   no lower-case letter follows, the whole run;
2. an optional capital and then a run of at least one lower-case letter;
3. a run of digits `0-9`.

The first alternative that applies gives a word; scanning continues after it. If none applies the
position advances by one unit (separators and all other characters are skipped). Each word is then
lower-cased. (`clientSecret` gives `client secret`, `APIKey` gives `api key`, `x-auth-token` gives `x
auth token`, `ABc` gives `a bc`.)

`sequences` = `secretWords` followed by `extraSequences`. `joined` = for each sequence of at least two
words, its words concatenated, plus `joinedExtra`.

`matchKey(key, plural)`:

0. For the new exact names only, skip this step if the key exceeds twice the longest name in
   `localizedPasswords` or `mnemonicKeys` (in UTF-16 units). Each character of the pinned aliases has at
   most two units in canonical decomposition, including uppercase `İ` that maps to `i`. A longer key
   cannot match; do not normalize it, because canonical ordering of long combining-mark runs can be quadratic.
   Otherwise take `NFC(key)`, lower-case ASCII `A–Z`, `Ñ`, `Ł`, `Ş`, `Ö`, and Cyrillic `А–Я`,
   and map `İ` to `i`. Compare against `localizedPasswords` and `mnemonicKeys` as exact, singular names. No whitespace or punctuation is removed,
   and the original key is never changed. Existing ASCII word/compact rules are unchanged.
1. `compact` = `key` lower-cased (the `lower` of section 3, plus U+0130 `İ` mapped to `i`) with every
   unit outside `a-z 0-9` removed. If `compact` is in `exactKeys`, true.
2. `w = words(key)`. If the last word equals `passLastWord` (`pass`), true.
3. For each word `x` of `w`: `base = plural ? x without one trailing "s" : x`. True when `x` or `base` is in
   `joined`; or `base` ends with a word of `suffixWords`; or `x` starts with a word of `prefixWords`.
4. For each sequence `S` and each start index `i` of `w`: true when for every `j`, `w[i + j] == S[j]` or
   (`plural` and `w[i + j] == S[j] + "s"`). (`w[i + j]` beyond the end of `w` is not equal to anything.)
5. Otherwise false.

`isSecretKeyName(key) = matchKey(key, true)`.

**Verdict** `keyVerdict(rawKey)`: `key` = `rawKey`, or when `rawKey` contains the text `[REDACTED` the
literal segments of `rawKey` (the text between placeholders, section 7) joined with one space. (A key
that was itself redacted is classified without its placeholders, so a second pass gives the first
verdict.) Then: if not `matchKey(key, true)`: `none`. If not `matchKey(key, false)`: `string` (only a
plural matched). If any word of `words(key)` is in `countWords` (`count`, `limit`, `max`, ...): `string`.
Otherwise `any`. So `pin` is `any`, `max_tokens` is `string`, `tokens` is `string`.

`strongerVerdict(a, b)`: `any` if either is `any`; else `string` if either is `string`; else `none`.

**Leaf placeholder** `leafPlaceholder(verdict, value)`: `none`: no replacement. A string: no replacement
when empty or a whole placeholder, else the placeholder `[REDACTED:key-context]`. A number: the placeholder
when `verdict` is `any`, otherwise none. Any other primitive (`null`, boolean): none.

The default **skip keys** are `type` and `id` (`structuralSkipKeys`): in `compat` a primitive value under such
a key is kept byte for byte and never scanned; in `strict` a string is scanned (9.3). Containers under skip
keys are walked.

**Public API.** `isSecretKeyName(key)` and `keyVerdict(key)` are public in every language. The verdict (`none`,
`string`, `any`) is the value-shape rule behind `max_tokens` staying visible while `pin` and `password` numbers
are replaced; a caller that redacts structured data of its own (headers, form fields) needs it, so a language
MUST NOT hide it behind the JSON walker. Names follow the language (`keyVerdict`, `key_verdict`, `KeyVerdict`);
the results are the strings `none`, `string`, `any`. These name-only APIs do not infer a verdict from the value.
A field API that redacts by key and value (such as Go's `RedactField`) uses the same value-aware `seed`
verdict as the JSON walker (4.25): a string with at least three leading BIP39 words gets `string`, whereas
an ordinary or numeric seed does not get a verdict from its key.

## 7. Placeholders, hits and splicing

**Placeholder grammar** (`patterns.placeholder`): `[REDACTED` then optionally `:` rule `[^\[\]:WS]+` and
optionally `:` suffix `[^\[\]]*`, then `]`. So `[REDACTED]`, `[REDACTED:rule]` and
`[REDACTED:rule:suffix]` are placeholders. `placeholderEndAt(text, i)` is the end of the longest such
placeholder that starts exactly at `i` (the grammar has one match length per start), or `-1`.
A **whole placeholder** is a string that is exactly one placeholder from its first to its last unit. The
end anchor is the end of the text and nothing else: a placeholder followed by a final line terminator
(LF, CR, U+2028, U+2029) is **not** a whole placeholder (`{"token": "[REDACTED]\n"}` is replaced). An
implementation uses a full-string match (`fullmatch`, `\A...\Z`); Python `$` and Go/Python `re.match` with
`$` accept a final `\n` and are not conforming. Vectors in `nested-json.json` cover all four terminators.
`literalSegments(text)` is `text` split by every (non-overlapping, left to right) placeholder; it has
one more element than there are placeholders; empty elements are kept.

**Numbered form (decided 2026-11-18).** The rule part of a placeholder may end with `#<n>`
(`[REDACTED:npm#2]`): the grammar above already admits it (`#` is a unit of the rule class), and it is a
placeholder like any other (whole-placeholder tests, `isPlaceholderValue`, idempotence, `literalSegments`,
restore). Only object-key collisions write it (section 8, **key collisions**; it goes inside the last
placeholder of a key, also of a key that merely contains placeholders).

**Read form**: `[REDACTED:` + `shorten(ruleId)` + `]`, where `shorten` removes one leading prefix of
`stripPrefixes` (`@secretlint/secretlint-rule-`, then `mobilerun-redaction/`, tried in that order, each
at most once). Rule ids written by the standard tier have no prefix. No unit of the secret appears in
the placeholder. (The 0.1.1 `last4` form is a TypeScript extension, section 13.)

**merge(hits)**: stable-sort by `start` ascending (equal starts keep their order: pipeline order, then
the order the rule returned them). Then fold: keep a list; for each hit `(id, s, e)`: if the list is
non-empty and `s <= last.end` (overlapping or touching), set `last.end = max(last.end, e)` and keep
`last.id` (the id of the earliest-starting hit of the group, the first listed on equal starts);
otherwise append `(id, s, e)`. The result is sorted, non-overlapping and non-touching.

**splice(text, hits)**: `h = merge(hits)`. Output = for each hit in order the text between the previous
end and `start`, then the read placeholder of its id; finally the text after the last end. Hits whose
range is empty (`s == e`) still produce a placeholder.

## 8. JSON contract

A **JSON value** is what a JSON parser produces: object, array, string, number, boolean, null.

- **Order.** Traversal and output order of object keys is the ECMAScript own-property order: keys that
  are canonical array indices (the decimal strings `0` to `4294967294` without leading zeros or sign)
  in ascending numeric order, then the other string keys in insertion order. An implementation that
  parses JSON MUST use an order-preserving decoder and apply this order when it walks (Go has no
  ordered `map`; Python dicts keep insertion order and need the index-keys-first step).
- **Duplicate keys.** The input has been parsed, so for duplicate keys the last value wins and the key
  keeps the position of its first occurrence (as in ECMAScript); only the surviving value is walked.
  Two different keys can also become the same key after redaction (two keys that each held a secret
  give the same placeholder text). **Key collisions (decided 2026-11-18): no value is lost.**
  Let the *output key* of an entry be its key after redaction (the key scan of section 9, size-limit
  placeholders included), and call a key **changed** when its output key is not the key itself. The rules, for
  one object, in contract order:
  1. **Reserved names.** Before the first entry, scan every input key that contains the text `[REDACTED` (no
     budget charge, no hits, the same key scan as the walk) and **reserve** each one the scan leaves as it is.
     In `strict` the scan covers only the keys, in contract order, whose running total length (with the keys
     before them in the object) stays within the remaining `chars` budget; a later key becomes the size-limit
     placeholder anyway (9.3), so it cannot be left as it is. A key over `sync.maxKeyChars` is not scanned. A key that
     redaction leaves unchanged always keeps its own name, whatever else collides; a changed key never takes a
     reserved name.
  2. A changed entry whose output key is neither reserved nor the name of an earlier entry of the object is
     stored under its output key.
  3. Otherwise (the name is reserved or taken), the entry gets a number. Take the **last placeholder** of the
     output key (the last match of the placeholder grammar, section 7). If it is exactly `[REDACTED:<rule>]` (a
     rule, no `:suffix`, and a rule that does not itself end with `#<digits>`), the entry is stored under the
     output key with `#<n>` inserted before the `]` of that last placeholder: `[REDACTED:npm#2]`,
     `token [REDACTED:npm#2] end`, `password=[REDACTED:generic-keyword#2]`. `n` starts at 2 and counts up per
     object and per output key in contract order; a number whose name is reserved or already in the output
     object is skipped. The `[REDACTED:size-limit]` key of a key over the limit or of a collapsed rest (9.3) is
     a changed key like any other; an entry written under a node limit (9.2 step 6) is an unchanged key.
  4. Any other output key (no placeholder, a last placeholder with a `:suffix`, the bare `[REDACTED]`, an
     already numbered last placeholder) keeps the old rule: the later value replaces the earlier one and the
     key keeps the earlier position.
  The first entry therefore keeps the plain key unless that name is written in the input, in which case the entry
  written there keeps it and the changed key is numbered. Idempotence: the next pass leaves a numbered key as it
  is (a placeholder is not a secret), so redacting the output gives the output.
- **Numbers.** A number under a key whose verdict is `any` is replaced as a unit by `[REDACTED:key-context]`.
  Every other number is untouched in value: its digits are never scanned. The data model is the IEEE 754
  double: a JSON number is parsed to the nearest double, and **equality of outputs is value equality** of
  those doubles. A serializer writes a double the way ECMAScript `Number::toString` does, so `1.0` is written
  `1`, `1e2` is `100`, `1E+21` is `1e+21`, `-0` is `0`, and an integer beyond 2^53 is the nearest double
  (`9007199254740993` becomes `9007199254740992`). `NaN` and the infinities are not JSON.
  **Equality across languages is compared at double level**: vectors and the corpus compare parsed values
  converted to doubles, never number text. A language with exact integers (Python `int`, Go `json.Number`)
  MUST return every number it does not replace **unchanged and exact** (the integer `9007199254740993` stays
  `9007199254740993`); it does not round to a double. TypeScript has only doubles and is unchanged: its output
  is the double. A differential run converts both sides to doubles before comparing.
- `null` and booleans are untouched. The empty string is untouched.
- **Strings** are scanned as texts (4) and a string under a secret key is replaced whole (section 6 and 9).
- **Keys** are redacted: a key of length up to 4096 is scanned (from 8 units in `compat` without `pii`, as texts are; from 1 in `strict` and with `pii`) with the `detect` of the tier (the standard
  rules of the mode and, with the `pii` option, the `pii` rules; in the full tier the full-tier rules too, 9.4) and spliced
  when it holds a secret or a personal datum (it
  can hold one, e.g. `{"password=hunter2xx": 1}`, or in the full tier a key that is itself an npm token); a shorter
  key cannot match and a longer one is left as it is in `compat` (strict: section 9).
- **Invalid JSON.** A JSON entry point that takes JSON **text** (Python and Go; the TypeScript entry points take
  values, not JSON text, so this does not apply to them) and receives text that is not valid JSON returns, as
  its value, the text-tier redaction of the raw input (section 9.1, so nothing unscanned is returned), together
  with an invalid-JSON error indication in the language's idiom (Go: the redacted bytes and `ErrInvalidJSON`;
  Python: a result flag or an exception that carries the redacted text). It never returns the raw input.
- Non-JSON values (`NaN`, infinities, functions, symbols, dates, class instances, cycles) are out of
  contract. TypeScript handles them as section 13 says; other languages MAY reject them.

## 9. Tiers and modes

**Tiers**:

- `standard`: the rules of section 4.
- `full`: the standard rules plus the **full-tier rules** (`rules.json` `full`, sections 4.11 to 4.17): the
  secretlint preset `@secretlint/secretlint-rule-preset-recommend` 13.0.4 without `filter-comments` and `gcp`, AWS
  key id and account id scanning on, ported into the spec (INVENTORY.md). The full tier's `detect` is the merge of
  its rules' hits and the standard hits (4.17). Every implementation has the full tier. The full-tier rules see
  only the first `full.scanCap` (2,000,000) units of a text, in windows of `full.scanWindow` (100,000) units that
  overlap by `full.scanOverlap` (10,240) (stride = window minus overlap, last window ends at the cap; the hits of
  a window are moved by its offset and merged); the standard rules always see the whole text. A text longer than
  the cap is reported as the event `redaction.scan.capped`.

**Entry points** (TypeScript names; the contract is language neutral): redact a text, redact a JSON
value; each in the `standard` tier (the sync entry) and the `full` tier (the async entry). Every entry point takes the
mode and the boolean option `pii` (default false, 9.5).

**Modes**:

- `compat` (TypeScript default). The rule list is the `compat` list of 4.10. With `pii` off, prior formats retain
  their v0.2.0 outputs (pinned by the golden corpus), except for the shared placeholder guard in 4.6:
  `{"token":[REDACTED:github]}` stays unchanged. Mnemonics (4.25) and the exact localized names of section 6 add
  coverage in this mode too. The standard tier fails closed. The full tier fails
  open: when its rules fail it falls back to the standard rules, and a text beyond the scan cap is
  scanned by the standard rules only.
- `strict` (Python and Go default; an option in TypeScript). **No path returns text that was not scanned.**
  Any internal error, cap or limit gives an error placeholder or `[REDACTED:size-limit]` for the unscanned
  remainder. Its rule list is the `strict` list of 4.10, a superset of the 0.3.0 list: the short-secret fixes (short values
  under secret keys in text, escaped-quote keys and the `=>` separator, every `dr_sk_` form, the full Bearer credential)
  exist in `strict` only, and a text of any length is scanned.

### 9.1 Text, standard tier

`redactText(text, maxChars)` returns `(text, hits)`:

1. If `length > maxChars` (default `sync.maxChars`, 4,000,000): return `[REDACTED:size-limit]` with the hit
   `(size-limit, 0, length)`.
2. If `length < 8` in `compat` without `pii`: return the text and no hits (in `strict`, and with `pii`, the text is scanned).
3. Detect once and splice once. If no hits, return unchanged. If the whole source is valid JSON, grow
   each hit to the syntax unit it touches before splicing, so the result stays valid JSON. Each rule's hit
   grows on its own, in order of start (equal starts in rule order), before the hits are merged; the grown
   ranges are then merged. A merged hit that starts in one string and runs past its closing quote therefore
   cannot hide a hit the merge absorbed in a later string:
   - A hit inside one string stays inside its content (the quotes stay) and grows to cover any escape
     sequence it would split. The text from the closing quote of that string to the end of the member where
     the hit ends (a key takes its value with it) is also scanned on its own, keys in place: the rules run over
     it as a text (with the full-tier rules in the full tier), and the hits they find join the hits to grow.
     The reported hits are then merged with them.
   - A hit that starts at the `{` or `[` of a value replaces that whole value, up to its matching bracket.
   - A hit that starts inside a number, `true`, `false` or `null` token replaces the whole token. Syntax after
     the token that the hit also covers stays.
   - A replaced scalar or container becomes a JSON string holding its placeholder, but only when the
     top-level value of the source is an object or array. A source that is itself a bare number, `true`,
     `false` or `null` gets the unquoted placeholder (`4111111111111111` becomes `[REDACTED:card]`).
   - A hit inside a replaced value is absorbed. A hit that covers only whitespace, `,`, `:` or closing
     brackets changes nothing.
   - If one hit reaches into a second value, return the JSON string `"[REDACTED:error]"` with the single
     full-source `error` hit. This also holds for a hit that starts between values and reaches a token.

   The reported hits are the merged hits with their original ranges. Size-limit results are unchanged. Invalid JSON source uses the ordinary
   text splice.
4. An unexpected failure at any point (both modes): return `[REDACTED:redaction-failed]` and the hit
   `(redaction-failed, 0, 0)`.

### 9.2 JSON value, standard tier, `compat`

State: `nodes = maxNodes` (default 500,000), `chars = maxChars` (4,000,000), `maxDepth` (64), skip keys
(`type`, `id`), `hits` (receives the hits: rule id and range, section 11). `limit(id)` appends `(id, 0,
0)` and gives the read placeholder of `id`. `walk(value, depth, verdict)`:

1. If `nodes <= 0`: `limit(size-limit)`. Else `nodes -= 1`.
2. A string: empty is returned. `leafPlaceholder(verdict, value)` replacement: append `(key-context, 0,
   length)` and return the placeholder. If `length > chars`: `chars = 0`, `limit(size-limit)`. Else `chars -=
   length`, scan as a text with no length cap, append its hits, return its text.
3. Any other primitive: `leafPlaceholder`; a replacement appends `(key-context, 0, 0)`.
4. A container with `depth >= maxDepth`: `limit(depth-limit)`. (The root has depth 0; a container is walked
   when its own depth is below the limit; a primitive is never depth-limited.)
5. An array: for each element in order: if `nodes <= 0`: append `limit(size-limit)` as the next element and
   stop; else the element is `walk(element, depth + 1, verdict)`.
6. An object: for each key in contract order: if `nodes <= 0`: store `limit(size-limit)` under the key as it was
   (an unchanged key: it keeps its name, section 8 **key collisions**) and stop. Else `outKey` = the key redacted (section 8, with its hits appended to `hits`). If the
   key is a skip key and the value is a primitive: `nodes -= 1`, `out[outKey] = value` unchanged (`compat`; strict
   scans a string, 9.3). Else
   `out[outKey] = walk(value, depth + 1, strongerVerdict(verdict, keyVerdict(key)))`.
7. The root call is `walk(value, 0, none)`. Any unexpected failure replaces the whole value by
   `[REDACTED:redaction-failed]`.

Counting rule worth stating: a string that does not fit in the remaining `chars` empties the budget, so
every later non-empty string that is not under a secret key is `[REDACTED:size-limit]`.

### 9.3 JSON value, standard tier, `strict`

The walk is **iterative** (explicit stack; no recursion, no stack overflow) and keeps to the same limits
(`strict.maxChars`, `strict.maxDepth`, `strict.maxNodes`, same defaults). It differs from `compat`:

- `limit` placeholders replace anything not scanned: node, character or depth limit, an over-long key, a
  value outside the JSON model (`[REDACTED:redaction-failed]`), a cycle (`[REDACTED:circular]`).
- A key is scanned by the same leaf scan as a string leaf: the rules of the `strict` list (4.10), and the `pii` rules
  when the option is set, whatever its length (`{"token=hunter2": 1}` gives the key `token=[REDACTED:generic-keyword]`).
- Keys count against `chars` (their length) too. A key longer than `sync.maxKeyChars` (4096) or longer than
  the remaining `chars` empties the budget and is replaced by `[REDACTED:size-limit]`.
- When `nodes` runs out inside a container, the rest of the container is **collapsed**: an array gets one
  more element `[REDACTED:size-limit]`; an object gets one entry whose key and value are both
  `[REDACTED:size-limit]` (the key of the first unscanned entry is raw text and is not returned). The
  container is then complete.
- A leaf scan that fails gives `[REDACTED:redaction-failed]` for that leaf.
- **Skip keys exempt a value only from the key-context replacement.** A string under a skip key (default `type`,
  `id`) is scanned as a text like any other leaf (a token under `id` is redacted) and is not replaced by
  `[REDACTED:key-context]` even when an ancestor key is secret; a number, boolean or `null` under a skip key is
  returned unchanged (there is nothing in it to scan). Strict therefore **never returns text that was not
  scanned, without exception**. `compat` is unchanged (9.2: the skip-key string is returned as it is).
- **Decided 2026-11-18:** the strict details above are accepted as written: a `Date` or class instance
  (anything that is not a plain object, array or primitive) becomes `[REDACTED:redaction-failed]`, keys count
  against `maxChars`, and the rest of a node-exhausted object collapses into one `[REDACTED:size-limit]` key.

Everything else (order, verdicts, number handling, key redaction) is as in 9.2.

### 9.4 Full tier

- `compat`: text: `detect` is the full-tier rules over the first `scanCap` units (windowed) plus `detect`
  over the whole text, merged (4.17); apply the JSON safety net in 9.1 when splicing. A detector failure emits the event `redaction.detect.failed` with the
  error class only, then returns the result of `detect` alone, or `[REDACTED:error]` with the hit `(error,
  0, 0)` if that fails too. JSON: each string leaf is a text of this kind; **keys are scanned with the full tier's `detect`
  (4.17, no windows: a key has at most `sync.maxKeyChars` units), not only the standard rules** (decided
  2026-11-18; the standard rules are those of the mode, 4.10, and the `pii` rules when the option is set), with the
  key rules of section 8 otherwise unchanged; no depth, node or character limit (a TypeScript behaviour kept for compatibility).
- `strict`: text: **first** the total-character cap as in 9.1: a text longer than `strict.maxChars`
  (4,000,000) is replaced whole by `[REDACTED:size-limit]` with the hit `(size-limit, 0, length)`, before any scan
  (no scan work is spent on it). Then as `compat`, except that a detector failure returns `[REDACTED:error]`
  (no fallback), the units beyond `scanCap` are replaced by `[REDACTED:size-limit]` (the hit `(size-limit, cap,
  length)` is merged with any hit it touches), and `last4` is ignored (no hit of the strict mode carries a
  character of the text: the placeholder is always the read form). JSON: the strict walk of 9.3 with each leaf scanned by this text rule and each key scanned with the
  full tier's `detect` of the `strict` mode (4.10) and the `pii` rules when the option is set (the key size rules of
  9.3 are unchanged).

### 9.5 The `pii` option

`pii` (boolean, default false) is an option of every entry point, both tiers and both modes. When it is true, `detect`
(4.) runs the rules of `pii` (4.19 to 4.24) after the rules of the mode, and everything else is as without it: the
same merge and splice (section 7), the same limits, the keys of a JSON value scanned with the same `detect` (8), and
in `strict` the same walk (9.3). It adds the rule ids `email`, `iban`, `card`, `phone`, `ip`, `otp`, `imei`, `mac`, `geo`, `address`, `dob` and `ssn`, and nothing else changes;
with the option false the output is byte-identical to the output of a version without the option. The option is
passed to the leaf scan of the full tier too (9.4: its hits are merged with the full-tier hits). It is **not** a mode and
not a tier: the same `pii: true` works in `compat` and in `strict`. Out of scope: names, postal addresses without a label
(4.29) and any detection that needs a model.

## 10. ReDoS rules

1. Every pattern passes `recheck` (the npm package `recheck`, a version released at least 7 days ago,
   pinned exactly) with status `safe`. Anything else fails the lint, with one bounded exception for a timing
   false positive: `recheck`'s fuzz checker measures time, so on a loaded machine it can call a safe pattern
   `vulnerable`. A `vulnerable` verdict is never erased by another run (no "a second seed says safe, so pass").
   Instead the **attack string `recheck` produced** (its pumps, prefixes and suffix) is built at 100 KB and 1 MB
   and run through the scaling harness of item 5 in JavaScript and Python. If the growth is super-linear (the
   same ratio and absolute bounds as item 5, or the run does not finish in 20 s) the lint fails and reports the
   attack. If the harness does not confirm it, the lint passes with a `WARNING` that carries the attack string,
   so the doubt stays visible in the log. A verdict `unknown`, or `vulnerable` without an attack string, fails.
   (`tools/lib/recheck-gate.ts`; the self-test plants the grammar-clean ReDoS `a*a*a*a*b` and expects it to fail
   with its attack.)
2. The grammar of section 2 bans nested quantifiers and unbounded lazy quantifiers, and bounds lazy
   quantifiers to 64.
3. An unbounded quantifier whose class overlaps the token that follows it needs a disjoint required literal
   after it (a rule of design; `recheck` and the scaling test enforce it).
4. Work per candidate is bounded or linear; a rule restarts a failed scan so that no unit is the start of
   more than a bounded number of attempts (`restart at matchStart + 1` only where the attempt did bounded
   work; `restart at the start of the rejected value` where it is linear).
5. `tools/lint-spec` runs two **scaling tests**. The first: generated attack strings (each unit of a list that holds
   unterminated quotes, repeated keywords of the key lists, `a-` runs, whitespace runs, escape runs,
   percent triples, PEM headers, key-format prefixes) are repeated to 100 KB and to 1 MB and run through every
   pattern in JavaScript and in Python. The time at 1 MB must not exceed 30 times the time at 100 KB (floor 10
   ms) and 3 s absolute. The second runs the same attack strings through the interpreter (`detectSyncHits` of the
   TypeScript package: every rule kind with its restart loops, not only the raw patterns) at the same sizes with the
   same ratio and a 15 s absolute bound. Each run is a subprocess under an external deadline; the three runs
   (JavaScript patterns, Python patterns, interpreter) start together. Before a measurement fails it is repeated
   up to twice and the best time per size counts (the retries are printed); the bounds do not change.
   Working on one rule: `bun tools/lint-spec.ts --only <rule id or kind>[,...]` runs the schema and rule checks and,
   for the patterns of the named rules only, grammar, compile, recheck and scaling (with the attack units that
   belong to them; the interpreter scaling only over the units of the selected full-tier rules), and prints what
   it skipped. The recheck verdicts are cached per pattern in `tools/.cache` (key: recheck version, gate settings,
   pattern; `--no-cache` analyses everything again). `--only-scaling` runs just the scaling stages. The full
   run without `--only` stays the gate, in CI as the jobs `spec` (`--skip-scaling`) and `spec-scaling`.
6. Every call has a total-character cap (`sync.maxChars`, `strict.maxChars`).

## 11. Metadata

- No `last4` in any code path of the spec (the 0.1.1 form is a TypeScript extension for old consumers).
- Python and Go hit statistics are `(rule id, count)` only. **Ranges are not exposed** (they reveal lengths).
- Error events carry the error class only, never the message (a message can echo input).
- Ported secretlint data drops its message templates (they print the secret).
- No input fragment, secret or matched text appears in an error, an event or a log line.
- The TypeScript `stats.hits` carry rule id and range (no text); that is a TypeScript extension kept for
  compatibility.

## 12. Spec integrity

Each language package **embeds** the spec: the data of `rules.json`, `keys.json` and `algorithms.json` is part
of the package itself, so a package runs without reading any file at runtime:

- TypeScript: a generated module (`ts/src/spec-data.generated.ts`) that holds the three files as constants and
  their hash. It uses no file system, no Node built-in and no `import.meta`, so every entry (including
  `./sync`) runs in any JavaScript runtime.
- Python: package data, or a generated module, as the implementation chooses. Go: a `go:embed` copy.
- `hash = SHA-256( for name in [rules.json, keys.json, algorithms.json]: name + NUL + bytes + NUL )`, hex,
  lower case, where NUL is the byte 0.
- **The hash is checked in CI, not at runtime.** `tools/sync-spec` generates the embedded form of every language
  from `spec/`; `tools/sync-spec --check` fails when any generated file differs from what it would generate
  (this covers the data and the hash). It runs in the CI jobs of the spec and of each language and, on the tagged
  commit, in the release workflow; each language also has a unit test that its embedded data equals the files of
  `spec/` and carries their hash. A language MAY additionally check the hash at import.
- At import/initialisation every package refuses to start (and MUST NOT process any input) on an unsupported
  `specVersion` or an empty rule set (no pipeline entries or no `secretWords`).
- Error messages for these failures name the failure, never the data.

## 13. TypeScript extensions

These exist for compatibility with v0.2.0 and never change what is detected:

- Async signatures and `bigint` values (a `bigint` counts as a number).
- `restoreRedacted(redacted, stored)` and its options (restores values behind placeholders from a stored copy). It
  also maps **placeholder keys** back: an incoming key that is or contains a placeholder (plain or numbered)
  is replaced by the one stored key of the same object whose redaction, named as in section 8 with the standard
  rules or the full tier, is exactly that key, and its value is restored against the stored value. No such stored
  key, more than one, or one that an earlier incoming key already took: the incoming key stays and the path is
  reported as a conflict. Paths of conflicts below a restored key are built from the key the
  client sent (the placeholder key), never from the stored key (a secret).
- The 0.1.1 `last4` placeholder `[REDACTED:<rule>:<last4>]` for matches of at least 16 units (`opts.last4`);
  brackets in the last four units are replaced by `*`. `last4` has no effect in `strict`.
- `CREDENTIAL_KEY_RE` (the 0.1.1 substring matcher; a TypeScript constant, not spec data), `STRUCTURAL_SKIP_KEYS`.
- Input shapes outside JSON in `compat`: `Date` is returned as is; typed arrays and buffers become
  `[REDACTED:size-limit]`; an `Error` is read as `{name, message, stack}`; an object with `toJSON` as its
  result; a cycle becomes `[REDACTED:circular]`; a non-string text is turned into a string.
- `detect` override, `onEvent` callback, `skipKeys` option.
- The hits of the full tier carry the 0.2.0 rule id `@secretlint/secretlint-rule-<id>` in `hits` (the placeholder
  shortens it to `<id>`, section 7); the other languages report `<id>`.
- The `last4` threshold (16) and masked characters (`[` and `]`).

All data of these extensions is **TypeScript constants in `ts/src`**, outside the hashed spec files: changing
one never changes the spec hash that Python and Go embed, and none of them affects detection of the standard
tier.

## 13a. Per-language API notes

The contract is language neutral; these points keep the languages from drifting in details a signature
can hide:

- **An explicit limit of 0 means 0.** `maxChars`, `maxDepth`, `maxNodes` (and any other numeric limit) given as
  0 are applied as 0 (a text over 0 characters is replaced whole); only an **omitted** limit means the default.
  A language whose zero value is indistinguishable from omitted (Go) takes pointer-valued limits, with a small
  helper to build them, instead of treating 0 as unset. (TypeScript uses `??`, so an explicit 0 already
  counts.)
- Defaults of the limits are the values of section 9; an implementation never hard-codes another default.
- `strict` is the default mode in Python and Go and an option in TypeScript (section 9).
- The key predicate and verdict are public (section 6).
- **Go: two deviations beyond the limits are allowed** (decided 2026-11-18), both fail closed and never
  leave text unscanned: (1) the strict parse budget of `RedactJSON` counts the strings of secret-named keys too
  (the other languages receive a parsed value, so they cannot meet this limit earlier than the walk does); (2) when
  the node limit cuts a container, the cut is made in document order (the order Go's streaming decoder sees the
  members), not in the contract order of section 8. Every cut part is replaced by `[REDACTED:size-limit]`.

## 14. Conformance vectors

`vectors/*.json`: `{ "description", "cases": [ ... ] }`. A case has `name`, `input` (or `inputGen`), an
optional `mode` (`compat` default, `strict`) and `opts` (`maxChars`, `maxDepth`, `maxNodes`, and the boolean `pii`), and either
`expected` (both tiers give the same output) or `expectedSync` and `expectedAsync` (the full tier finds more).
`inputGen` and `expectedGenSync` / `expectedGenAsync` give a long string as `{ "parts": [[unit, times], ...] }`,
the concatenation of each unit repeated. A string input runs through the text entry point, any other JSON
value through the JSON entry point. The output (a string or a JSON value) must equal the expected value
exactly; for JSON, object key order is compared as the contract order. Field names are fixed (consumers
read `expectedSync` / `expectedAsync`). Every vector must also be idempotent (redacting the expected output, with
the same mode and the same `pii` option, gives the same output).

The vectors cross every cap: text longer than `maxChars`, depth and node limits, leaf and key size limits,
the scan cap and the window overlap of the full tier. `corpus/` holds the seeded differential corpus
generator's recorded outputs for the TypeScript reference (`golden-*.json`); a differential job runs the
same seeded corpus through every implementation.

The release gate (`tools/release-diff.ts`) runs every vector, the must-stay corpus (`false-positives.json`), the context
matrix (`tools/lib/contexts.ts`, each text vector inside 12 wrappers) and the JSON property (`tools/lib/json-property.ts`)
through the last release and the working tree. Output changes of the working tree that are intended are listed in
`changes/unreleased.json`, known misses of the matrix and the property in `gaps.json` (each tied to a bullet of section
15, schemas in `schema/`). The matrix cases also run through the differential job in every language. Vectors
longer than 20,000 units run unwrapped only, and so do vectors whose input is a JSON object or array: wrapped,
that text is only text, the JSON contract it tests does not apply, and the JSON property covers the JSON
shapes. Units of the input that are JSON syntax (braces, brackets, commas, colons, white space and the quotes
that delimit a string) are not counted as hidden or shown when the gate compares two outputs for a text that is
a valid JSON document. A documented narrowing that makes text visible is listed in `changes/unreleased.json` as
a `leak` entry with a narrow `case`.

## 15. Known portability risks

- **Entropy comparison**: floating point. `log2` differs between engines in the last bit (Node and Bun
  already differ, so the TypeScript tests and production can disagree inside the band); section 5.4 fixes the
  summation order and the `log2` (fdlibm). A value within about 1e-9 of 3.4 can decide differently on a
  platform `log2`; the vectors and the corpus stay 1e-5 or more away from the threshold.
- **Percent decoding**: UTF-8 decoding of `%XX` runs must reject exactly what ECMAScript
  `decodeURIComponent` rejects (overlong forms, surrogate code points, truncated sequences); then the value
  is left whole (4.9).
- **Unicode letter guard** (full tier, 5.6): the table is pinned to Unicode 15.0.0 and is data of the spec; a
  language must not use its own `\p{L}`, `unicodedata` or `unicode.IsLetter`, whose Unicode version differs
  (the generator lists the code points where Node 26 differs: only letters added after 15.0).
- **Unit counting** (section 1): the most likely source of drift (astral characters inside values and keys,
  lone surrogates, invalid UTF-8 in Go).
- **Numbers**: the double model of section 8 is the contract; big integers are rounded, not preserved.

### Known detection gaps

These are limits of what the rules find, not portability risks. A vector pins what is found; a gap is not a vector
that expects the miss, so closing one later changes no existing vector.

- **Secrets in prose**: `strict` finds a secret after a secret word without a separator when the value holds a digit or
  a symbol (4.10 item 6). A value of letters only (`my password is correcthorse`, `CorrectHorse`), of 3 units or fewer,
  one that stands further from the word (`the password for bob is hunter2`, `the password of the admin was hunter2`),
  and a login pair without spaces (`login with bob/hunter2`) stay visible. `compat` does not read these rules.
- **Internationalised email addresses**: `email` is ASCII (local part and host). An address with a non-ASCII letter
  (`person@例子.测试`) or in Punycode form with a Unicode local part is not found.
- **URL-encoded values**: `person%40example.com`, `%2B441234567890` and a code inside an encoded query value are not
  decoded by the `pii` rules (the `key-context` rule decodes only the names of query parameters and one level of a nested
  query, 4.9).
- **Email local parts** longer than 64 units: the match starts 64 units before the `@`; what stands before is left.
- **New PII classes** (4.26 to 4.31): an IMEI with the label but a failing Luhn digit, an IMEI of 16 digits (IMEISV) and a
  grouped 14-digit IMEI are not found; a bare Luhn-valid IMEI with a leading digit 2 to 6 is `card` (the card rule is
  earlier). EUI-64 addresses (eight pairs) and longer hex chains stay visible. A coordinate pair needs four decimals on both
  sides: `lat: 52.5200` and `lon: 13.4049` as separate fields, and `52°31′N`, stay, and in a text
  that is valid JSON as a whole, a pair written as two numbers (`[52.520008, 13.404954]`) reaches into a second value and
  gives `"[REDACTED:error]"` (9.1): redact the parsed value or write the pair as a string. An `address` value runs to the
  end of the line or the closing quote, so what follows on that line goes with it, a pair of numbers with an integer part of 0 on both sides (`0.5000, 0.2500`) is no coordinate, and a label that is not in the list
  (`location:`, `residence:`, `Wohnort:`) is not read. A date of birth needs a label and a four-digit year with a day and
  a month; two-digit years, compact dates and month names other than English stay. A Social Security number with spaces
  or without the dashes and the label stays, and so does one after `order`, `invoice`, `version`, `build`, `timestamp`,
  `port` or `trace`.
- **Phone numbers**: supported forms are in 4.20; a compact national number (`4155550123`) is found only after a phone
  label, so it misses without one, and shapes outside those bounds still miss. Combining a parenthesized trunk prefix with double spaces may miss.
- **IPv4** needs four groups with word boundaries: some version strings still look like addresses. Bare
  `fe80::1` and `::1` without brackets or zones still miss; IPv4 tails are not part of the IPv6 match.
- **OTP codes** need a supported context (4.22). Digits alone in a table cell and unsupported words or brands miss.
  Letters followed only by digits stay visible after every `code:` label, not only after a bare `Code:`
  (`verification code: XY123456`, `Your code: AB1234`).
- **Mnemonic formatting**: words on separate lines, numbered words (`1. pipe 2. hour …`), and words separated
  by hyphens or nonbreaking spaces may stay visible, even after a label if detection stops partway through.
- **Long following keys in raw text**: a quoted key starting with a BIP39 word may lose that word
  if its assignment delimiter (`:` or `=`) falls outside the 256-UTF-16-unit lookahead, including any
  space after the closing quote. Following keys in valid whole JSON are protected.
- **Escaped JSON mnemonic labels** such as `\"mnemonic\":\"pipe hour maid\"` are not recognized as
  keyed labels in raw text. Parse or decode the payload before redacting if those labels must be checked.
- **Card and IBAN formatting**: groups separated by line breaks may stay partly or fully visible. A dot-grouped
  number of 13 to 19 digits that passes Luhn is a card, even if it is a number in German notation. The card rule skips numbers after `order`, so `payment for order 4111111111111111` stays visible
  even though the number passes Luhn.
- **Localized password keys**: only the listed exact names are guaranteed. Compound keys (`DB_PASSWORT`,
  `neuesPasswort`) and ASCII spellings (`haslo`, `sifre`, `contrasena`) may miss.
- **Credential URIs and encoding**: scheme-less proxy `proxy u123:pw987@1.2.3.4:1080` is not a credential URI;
  SOCKS URI usernames are kept even when the password and host are masked. Standalone base64 of `password=hunter2`
  (`cGFzc3dvcmQ9aHVudGVyMg==`) is not decoded.
- **Bearer credentials** may stop at an escaped quote (`Bearer "abc\"def"`), or look like a kept prose word
  (`Authorization: Bearer tokens`).
- **Structured or multiword values in text** can remain partly or wholly visible. `strict` (4.18) masks a bracketed
  value (`token := {"value": "hunter2"}`, `password=[x,hunter2] tail`), a value on the line after a quoted key
  (`{"token":\n "abc"`, `{"token":\n {"value": "hunter2"}}`), SQL and CSV doubled quotes (`password: 'it''s secret'`), a
  YAML block scalar (`password: |` and its indented lines) and a triple-quoted string whole. What stays: an unquoted
  multiword value (`DB_PASSWORD: correct horse battery staple`, `password=correct horse battery staple`) is masked up to
  its first space only; no rule that leaves ordinary trailing prose alone was found (decided 2026-12-08). A bracketed
  value is read only up to `valueLimit` and with double-quoted strings (`{'a': '}'}` ends at the first `}`); a block
  scalar needs `:` as separator and a header that ends its line; a value on the next line is read only for a quoted
  key and `:`, so `{"sessionid":\n "hunter2"}` (`sessionid` is no key name of section 6) and YAML `token:\n  "abc"` stay visible. `compat`
  masks none of this beyond what it did. Redact parsed JSON for structured data. When the whole text is valid JSON, a hit
  at the `{` or `[` of a value replaces that whole value (9.1), so `{"token": {"value": "hunter2"}}` becomes
  `{"token": "[REDACTED:generic-keyword]"}` in `strict`.
- **Structured values, known gaps** (4.18, not fixed here): a triple-quoted string with an escaped triple delimiter
  (`token = """a\"""hunter2""" tail`) ends at the escaped one and leaves the rest visible; a bracketed value
  reads only double-quoted strings, so a single-quoted string that holds a bracket (`password=['a]', 'hunter2'] tail`)
  ends early and leaves the rest visible; a YAML block scalar header followed by a comment (`password: | # note`) has no
  block scalar and masks the header word only; a block scalar in a YAML list item
  (`- password: |` followed by `  description: stays`) takes the sibling fields at the key's indent plus two as lines
  of the block, so they are masked too.
- **Key verdicts in text** (4.18) are those of JSON keys, so a design token such as `spacing_token: 16px` is redacted in
  `strict`, as `{"spacing_token": "16px"}` is in JSON.
- **Known over-redactions** (kept on purpose, not fixed here): `git@github.com:org/repo` is an email; `offset +10000000` is
  a phone number (a `+` and 8 digits); the Bearer credential of `strict` takes everything up to whitespace or a quote, so
  `Bearer abc)` takes the parenthesis.
- **Known misses** (also not fixed here): an unseparated number such as `4155550123` without a phone label; the version word
  list of 4.21 is not exhaustive (`ios: 10.0.0.1` with a colon is kept, `release 1.2.3.4` is not).
- **Template values**: `password="{hunter2}"` is redacted up to the closing brace (`{hunter2`), as in 0.3.0: the unquoted
  pair rule stops at a brace, and the quoted `{hunter2}` alone would be a stand-in (5.5).
- **Compat text and bare key words**: compat reads `password` and `secret` (also `api key`, `access token`, `auth token`)
  as text labels for any value. `token` and `credentials` are found only when the value holds a digit
  (`{"token": "abc12345xyz"}` yes, `{"token": "wIeJpmVfbW"}` no), `auth` and `pin` never; `strict` finds all of them.
  Redact parsed JSON for structured data.
- **Seed phrases under a mnemonic key**: `mnemonic` is a key word in no mode, so the value of `{"mnemonic": "..."}` as text
  stays visible.
- **Numbers under a secret key in text**: `strict` does not replace a number under `credentials`
  (`{"credentials":94122287}` stays visible, also with 18 digits or more); under `password`, `secret` and the other keys that
  hold numbers it becomes a quoted placeholder (`{"password":123456789}` gives `{"password":"[REDACTED:generic-keyword]"}`).
- **Values that run to the end of the line in JSON text**: a label, header, URL with userinfo or connection string at the end
  of a string value is replaced up to the closing quote and the output stays valid JSON (9.1). A pair behind escaped quotes,
  a Bearer credential in quotes and an unterminated quote at the end of such a value can stay visible.
- **Quoting added by the surrounding text**: in a JSON string, an array item, a YAML list or a quoted argument the quotes of
  a vector become escapes (`\"`) or sit inside other quotes. The pair, header and `aws_account_id` rules then read the
  backslash as part of the value or do not see the quote: `{\"sessionid\":\"hunter2\"}` stays visible, and some kept
  stand-ins (`Authorization: Basic [REDACTED:x]`) are redacted. The context matrix lists the vectors.
  The exact localized password names of section 6 are not read after an opening single quote (`'Passwort=geheim123'`) or
  between escaped quotes (`{\"passwort\":\"geheim123\"}` inside a string), and a seed phrase under a key in escaped quotes
  (`{\"seed\":abandon ability able about}` inside a string) stays visible in both modes.
  The structured shapes of 4.18 lose their opener the same way: a triple-quoted string inside other quotes or a JSON
  string, and a value on the line after a key inside a JSON string (the break is the two characters `\n`), stay visible
  in `strict`.
