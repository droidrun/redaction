# Changelog

## 0.6.0 (2026-12-08)

### Now visible

- A labelled seed phrase of a supported length that ends a sentence keeps the text after it when that text starts with a word that is not a BIP39 word: `mnemonic: <12 words>. Reply with just the word ok.` becomes `mnemonic: [REDACTED:mnemonic]. Reply with just the word ok.` (0.5.0 masked the whole line). Any other labelled value still masks to the end of the line. Re-redacting `mnemonic: [REDACTED:mnemonic].` keeps its full stop.

### Detection changes

- With `pii`, a compact national phone number after a phone label is masked: `phone: 4155550123`, `Tel. 030123456789`, `mobile=01512345678`, `call 4155550123` and `Handy: 015123456789` give `[REDACTED:phone]` for the number (7 to 15 digits). The same digits without a label (an epoch, `build 4155550123`, `id: 4155550123`) stay visible.
- With `pii`, cards and IBANs grouped with nonbreaking spaces (U+00A0), narrow nonbreaking spaces (U+202F) or dots are masked whole, like space-grouped ones: `4111.1111.1111.1111`, `DE89\u00a03704\u00a00044\u00a00532\u00a00130\u00a000`. Groups separated by line breaks and `payment for order 4111111111111111` stay visible.
- With `pii`, a card number followed or preceded by a further digit group is masked: `card 4111111111111111 1 USD`, `card 4111111111111111.1 USD` and `2 4111111111111111` keep the extra digits and mask the card. When a longer grouped candidate fails Luhn, its shorter parts cut at group separators are checked, longest first.
- Opt-in `pii` adds `imei`: a 15-digit IMEI with a valid check digit (`490154203237518`, or grouped `49-015420-323751-8`), and 14 digits after an `IMEI` label. The card rule still skips a number right after `IMEI`; the new rule takes it (`IMEI: 490154203237518` becomes `IMEI: [REDACTED:imei]`).
- Opt-in `pii` adds `mac`: six hexadecimal pairs separated by `:` or `-`, and the Cisco form `001a.2b3c.4d5e`. Exactly six pairs or three groups of four are an address: longer chains, the all-zero and the broadcast address stay.
- Opt-in `pii` adds `geo`: a latitude and longitude pair with at least four decimals each, in range (`52.520008, 13.404954`). A pair with fewer decimals, and a pair where both values are below 1 (`0.5000, 0.2500`), stays.
- Opt-in `pii` adds `address`: the value after a label (`address`, `street`, `Adresse`, `Anschrift`, `home address`, `shipping address`, `street address`, `billing address`) and `:` or `=`, up to the end of the line or the closing quote. The value has no length limit and ends at the end of the line or the closing quote of its kind (an escaped quote stays inside). The rule does not fire after `ip`, `bind`, `server`, `listen`, `host`, `remote`, `local`, `mac`, `email`, `wallet`, `memory` or `base` (`mac-address:`, `ip_address:`, `email address:`).
- Opt-in `pii` adds `dob`: a date after `DOB`, `date of birth`, `birthday`, `born on`, `Geburtsdatum` or `geb.` (`DOB: 1990-05-12`, `born on March 12, 1990`). A year alone and a date without a label stay.
- With `pii`, a seed phrase after an address label is masked as `address` (0.5.0 masked it as `mnemonic`), and an email under an address label also hides the rest of the line, a closing quote included.
- Opt-in `pii` adds `ssn`: a US Social Security number `AAA-GG-SSSS` (area not 000, 666 or 9xx, group not 00, serial not 0000), and nine bare digits after an `SSN` label.
- Without `pii`, the six rules above change nothing.
- `strict` (also with `pii`) masks a secret that follows a secret word in prose without `:`, `=` or `=>`, when the value holds a digit or a symbol: `the password hunter2 was rejected`, `my password is hunter2`, `set the password to Temp2026x`, `enter pin 4821`. The words are `password`, `passwd`, `passphrase`, `secret`, `token`, `pin`, `api key`, `access token` and `auth token`. Trailing punctuation is not part of the value (`my password is hunter2!` keeps the `!`) and is no evidence (`password is required!` stays), a word of the list before the value does not hide it (`secret token hunter2`), and a seed phrase after the word stays one masked phrase. Ordinary text such as `the password field is required` and `password reset link sent` stays. `compat` is unchanged.
- `strict` masks the value of `login with bob / hunter2` (also `log in` and `sign in`) and of a URL-encoded assignment such as `token%3Dhunter2` (up to an encoded `&`).
- `strict` masks a bracketed value after a secret key whole: `token := {"value": "hunter2"}`, `token => {"value": "hunter2"}` and `password=[x,hunter2] tail` give `[REDACTED:generic-keyword]` (`password=[REDACTED:generic-keyword] tail`). Before, only the first unit of the list or object was masked. `compat` is unchanged.
- `strict` reads the value on the line after a quoted key and a colon: `{"token":\n "abc"` and `{"token":\n {"value": "hunter2"}}` mask the value, also when the text is not complete JSON.
- `strict` reads SQL and CSV doubled quotes as part of the value: `password: 'it''s secret'` masks `it''s secret`.
- `strict` finds a key in a quoted subscript: `config['password'] = 'x'` masks `x`.
- `strict` masks the indented lines of a YAML block scalar after a secret key (`password: |`, `password: >-`) and stops at the next line that is not indented more than the key.
- `strict` masks the lines of a triple-quoted string after a secret key: `token = """` followed by lines and the closing `"""`.

## 0.5.0 (2026-12-07)

### Breaking

- Text that is valid JSON as a whole stays valid JSON after redaction. The placeholder of a scalar is quoted when the top-level value is an object or array: `{"password":123456}` becomes `{"password":"[REDACTED:generic-keyword]"}`. A hit at the `{` or `[` of a value replaces that whole value (`{"auth":{"type":"bearer"},"ok":1}` becomes `{"auth":"[REDACTED:generic-keyword]","ok":1}`), a hit in part of a number replaces the whole number, and a hit that ends inside an escape covers the escape. A hit that starts inside a string stays in that string's content, also when it runs past the closing quote; the text from that closing quote to the end of the member the hit ends in is scanned on its own, keys in place. `[REDACTED:error]` remains only when one hit that starts outside a string spans two values.
- A bare number as text, and a card number in a string leaf of the JSON walker, gets the plain placeholder without quotes: `4111111111111111` becomes `[REDACTED:card]`.
- Mnemonic detection now runs in default TypeScript `compat` mode without `pii`. Before: `mnemonic: my wallet backup` stayed visible. After: `mnemonic: [REDACTED:mnemonic]`.

### Detection changes

- Opt-in `pii` adds Luhn-checked cards starting with digits 2–6. Values immediately after `IMEI`, `ID` or `trace` stay visible.
- Opt-in IBAN detection checks mod-97 and recognizes compact, space-grouped and hyphen-grouped values. Overlapping valid IBANs are masked together, and a valid IBAN no longer produces partial phone or card hits. A value with an IBAN shape and a bad checksum is no IBAN: its digits keep the phone and card hits of 0.4.1.
- Opt-in `phone` covers `00`-prefixed international numbers and German national formats. `ip` covers IPv6 zone IDs such as `fe80::1%en0` and now leaves the IPv4 wildcard bind address `0.0.0.0` visible.
- Opt-in `otp` recognizes codes before or after their context, including multilingual labels, and excludes date-shaped values. The bare-code rule leaves `Invoice code: 482913`, `Order code: 482913`, and `HTTP error: Code: 482913` visible. The addressed-code rule still masks `HTTP error: Your code: 482913`.
- Bare alphanumeric `Code:` requires at least two uppercase ASCII letters and two digits. Error and exception labels suppress it. Letters followed only by digits, such as `ERR43` and `ARM32`, stay visible.
  Letters followed only by digits also stay visible after every `code:` label, not only a bare `Code:`: `verification code: XY123456` and `Your code: AB1234` are not masked.
- Localized password keys use NFC and case mapping. The standard-tier `mnemonic` rule covers keyed BIP39 lists, including inline arrays, and bare BIP39 runs or checksum-valid windows. Phrase labels also accept joined, snake-case and kebab-case forms. In valid JSON a label scans only the value that holds it, so `[{"mnemonic":"pipe"},"address"]` keeps `"address"`.
- The BIP39 wordlist is noted in `THIRD_PARTY_NOTICES.md`. Limits are documented in the README and SPEC §15.

### Now visible

These inputs were masked by 0.4.1 and stay visible now, by design:

- With `pii`, a date-shaped value after a code label (`verification code: 2026-12-02`, `code: 20261202`) stays visible in `strict`.
- With `pii`, a numeric value after an error, invoice, order, Android version or device model code label stays visible (`HTTP error: Code: 482913`, `Invoice code: 482913`, `Android version code: 482913`, `Device model code: 482913`).
- With `pii`, the IPv4 wildcard bind address `0.0.0.0` stays visible.
- In text that is valid JSON, a hit no longer takes ordinary text and JSON syntax of the neighbouring values with it: 0.4.1 replaced a run across the closing quote of a string, the new output hides the secrets of the strings concerned and keeps the rest.

## 0.4.1 (2026-11-26)

- Strict text redaction covers scheme-prefixed assignments and session IDs.
- In both `compat` and `strict`, an existing redaction marker no longer consumes the closing JSON brace.
- Strict authorization detection covers custom schemes, short Basic credentials, and quoted or punctuation-bearing Bearer tokens.
  Bearer values are redacted credential by credential; punctuation inside a match can be removed.
- Opt-in PII detection now covers grouped verification codes, international phone prefixes and extensions, and bare unique-local IPv6 addresses such as `fdab::`.

## 0.4.0 (2026-11-24)

Adds the opt-in `pii` option and short-secret detection in `strict` mode to all three implementations (TypeScript,
Python, Go), and prepares the repository for being public. `compat` mode output and the default of every call without
the new option are unchanged.

### New

- **`pii` option (off by default).** `pii: true` on the text and JSON entry points (sync and async, both modes, both
  tiers) also redacts emails, phone numbers, IPv4/IPv6 addresses and OTP codes in prose, as `[REDACTED:email]`,
  `[REDACTED:phone]`, `[REDACTED:ip]` and `[REDACTED:otp]` (spec sections 4.19 to 4.22, vectors in `spec/vectors/pii.json`).
  Without the option the output is unchanged. The option is `pii` in TypeScript (`redactText`, `redactJsonValue` and the
  sync entries), `pii=True` in Python (`redact_text`, `redact_json`) and `Options.PII` in Go.
- **Short secrets in `strict`.** In `strict`, text pairs use the key verdict of JSON keys: `password=x`, `token=hunter2`,
  `DB_PASS=hunter2`, `signing_key=abc` and `{"password":"x"}` are redacted, also with escaped quotes
  (`{\"token\":\"x\"}`) and the separators `=>` and `:=`; `token: expired` and a number under a count key
  (`max_tokens: 5`) stay. A pair inside the value of another (`auth: password: hunter2`, YAML parents) is found, and a value
  never starts after a line break. `dr_sk_` keys are redacted in any case and length, and the whole `Bearer` credential (up
  to whitespace or a quote). A text or object key of any length is scanned in `strict` and with `pii`. `strict` redacts at
  least everything 0.3.0 `strict` redacted (the old pair rules still run), except that after `=>` or `:=` a stand-in value
  stays. `compat` is byte-identical to before (golden corpus). Consumers that run `strict` (the default in Python and Go)
  redact more after the bump.
- **`restoreRedacted` knows strict and `pii` keys (TypeScript).** A key that was replaced in `strict` or with `pii` maps
  back to its stored key; a placeholder key that two stored keys could stand for stays a conflict.

### Repository

- **MIT license.** `LICENSE` at the root and in `ts/`, `python/` and `go/`; license fields in the npm and Python
  metadata; the wheel and the npm package carry `LICENSE` and `NOTICE`.
- **Third-party notices.** `THIRD_PARTY_NOTICES.md` (also `NOTICE` in each package): secretlint 13.0.4 (MIT; the full
  tier is ported from its rules, the fixtures in `spec/corpus/secretlint-13.0.4/` come from it) and the Unicode 15.0.0
  data of the letter table.
- **Install docs for a public repository.** Python over https (`git+https://github.com/droidrun/redaction.git@<sha>`),
  Go through the public Go proxy without `GOPRIVATE`; npm stays on GitHub Packages (needs a `read:packages` token).
- **Platform token rule.** The kind part of the `srt2` token is any lower-case word instead of a fixed list, so it
  redacts the same tokens or more.
- **Repository hygiene.** Internal names removed from comments, docs and tests; decision notes keep their dates, not
  their ids; `SECURITY.md`; `.github/secret_scanning.yml` for the synthetic fixtures; the CI uv is pinned to a newer
  version.

## 0.3.0

The redaction rules now live once, in a language-neutral spec, and three implementations follow it: TypeScript
(`@droidrun/redaction`), Python (`droidrun-redaction`) and Go (`github.com/droidrun/redaction/go`). For the
same input they give the same output, and CI checks that on every change.

### New

- **One spec, three languages.** `spec/` holds every rule, word list and threshold as data, with the exact
  algorithms in `spec/SPEC.md`. Python and Go are new; both have the standard and the full tier.
- **Full tier without secretlint.** The formats from the secretlint preset (AWS, GitHub, Slack, npm, 1Password,
  private keys, database connection strings, …) are ported into the spec. The package no longer needs secretlint
  at run time, so there are no runtime dependencies and no consumer-side patch.
- **Strict mode.** `mode: 'strict'` (an option in TypeScript; the default in Python and Go) never returns text
  that was not scanned: a failure, a cap or a limit gives a placeholder instead of the raw text. The default in
  TypeScript stays `compat`.
- **Keys follow the tier.** In the full tier an object key that is itself a token (an npm or Slack token, …) is
  redacted too.
- **Numbered key collisions.** When several keys of one object redact to the same key, no value is lost any more:
  the first keeps the plain key, the next ones become `[REDACTED:npm#2]`, `#3`, … (a key written as a
  placeholder keeps its name).
- **`restoreRedacted` maps keys.** A client that sends back a redacted key, numbered or not, gets the stored key
  back; a key without a match stays and is reported as a conflict.
- **`keyVerdict`** is exported next to `isSecretKeyName`.
- **Cross-language CI.** The same 19,000+ seeded cases run through the TypeScript, Python and Go
  implementations in CI and must give identical output; one version number for npm, Python and Go.

### Changes for TypeScript consumers of 0.2.0

- **AWS secret access keys** are reported over the secret itself, not from the key name. The placeholder text
  stays `[REDACTED:aws]`; only the covered range differs from secretlint.
- **Colliding keys are numbered** instead of the last value winning (see above). Code that relied on a collision
  dropping values will now see the extra keys.
- **Keys are scanned with the full rules** in the async path (see above).
- **No runtime dependencies.** `@secretlint/*` packages are development dependencies only; remove any patch you
  carried for them.
- Everything else is unchanged: exports, signatures, the `./sync` entry, the default failure modes and the
  placeholder strings.

### Upgrading

- npm: `pnpm add @droidrun/redaction@0.3.0`.
- Go: `go get github.com/droidrun/redaction/go@v0.3.0`.
- Python: pin the commit of the tag `v0.3.0` (see `python/README.md`); the package is not published to an index.
