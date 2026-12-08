<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/mobilerun-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/mobilerun.png" />
    <img src="assets/mobilerun.png" alt="Mobilerun" height="44" />
  </picture>
</p>

<h1 align="center">redaction</h1>

<p align="center">
  <strong>Secret and PII redaction for text and JSON: logs, traces and LLM prompts.</strong><br />
  One language-neutral rule spec, three implementations (TypeScript, Python, Go), byte-identical output.
</p>

<div align="center">

<a href="https://github.com/droidrun/redaction/blob/main/spec/SPEC.md">📜 Spec</a> · <a href="https://github.com/droidrun/redaction/blob/main/SECURITY.md">🔒 Security policy</a> · <a href="https://docs.mobilerun.ai">📕 Mobilerun docs</a>

[![CI](https://github.com/droidrun/redaction/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/droidrun/redaction/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/droidrun/redaction/go.svg)](https://pkg.go.dev/github.com/droidrun/redaction/go)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/droidrun/redaction/blob/main/LICENSE)
[![Discord](https://img.shields.io/discord/1360219330318696488?color=white&label=Discord&logo=discord&logoColor=white)](https://discord.gg/ZZbKEZZkwK)

[TypeScript](https://github.com/droidrun/redaction/blob/main/ts/README.md) · [Python](https://github.com/droidrun/redaction/blob/main/python/README.md) · [Go](https://github.com/droidrun/redaction/blob/main/go/README.md)

</div>

## What it catches

Secrets are replaced with a placeholder of the form `[REDACTED:<rule>]`, for example `[REDACTED:generic-keyword]`.

- Tokens and API keys of common providers (the full tier): AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, npm, 1Password and more. The list is in [`spec/INVENTORY.md`](spec/INVENTORY.md).
- Private keys (PEM blocks), credential URIs and database connection strings.
- JWTs and `Authorization`, `Bearer`, `Basic` and `Token` header values.
- `password=`-style pairs in text, including localized keys such as `passwort`, `kennwort` and `contraseña`, and the values of secret-named JSON keys (`password`, `api_key`, `x-auth-token`, `clientSecret`, …). Counts such as `max_tokens` stay.
- Seed phrases: keyed `mnemonic` and `seed phrase` values, `seed` only when followed by leading BIP39 words, and BIP39 runs or checksum-valid windows.
- With the opt-in `pii` option: email addresses, card numbers (Luhn), IBANs (mod-97), phone numbers including `00`-prefixed and German national forms, IP addresses including IPv6 zone IDs, and OTP codes before or after their code label.

## Install

### TypeScript

The package is on GitHub Packages, not on the public npm registry. GitHub Packages needs a GitHub token with `read:packages` for every install, even though the package is public. Add two lines to your `.npmrc`:

```ini
@droidrun:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

Then, with `NODE_AUTH_TOKEN` set to that token:

```sh
pnpm add @droidrun/redaction@0.4.1
```

For Docker builds, see [`ts/README.md`](ts/README.md).

### Python

The package is not on a package index. Install it from Git, pinned to the full commit SHA of the `v0.4.1` tag:

```toml
[project]
dependencies = ["droidrun-redaction"]

[tool.uv.sources]
droidrun-redaction = { git = "https://github.com/droidrun/redaction.git", rev = "314fbcb38bcfd94066b264cdca841c99dc7b46c6", subdirectory = "python" }
```

With pip:

```sh
pip install "droidrun-redaction @ git+https://github.com/droidrun/redaction.git@314fbcb38bcfd94066b264cdca841c99dc7b46c6#subdirectory=python"
```

### Go

```sh
go get github.com/droidrun/redaction/go@v0.4.1
```

## Quick start

Each example redacts one text and one JSON value. The text is `login password=hunter2hunter2 for ann@example.com`; the email is only redacted with `pii`.

### TypeScript

```ts
import { redactTextSync, redactJsonValueSync } from '@droidrun/redaction';

redactTextSync('login password=hunter2hunter2 for ann@example.com').text;
// login password=[REDACTED:generic-keyword] for ann@example.com

redactTextSync('login password=hunter2hunter2 for ann@example.com', { pii: true }).text;
// login password=[REDACTED:generic-keyword] for [REDACTED:email]

redactJsonValueSync({ user: 'ann', api_key: 'k-123', max_tokens: 100 });
// { user: 'ann', api_key: '[REDACTED:key-context]', max_tokens: 100 }
```

### Python

```python
from droidrun_redaction import redact_json, redact_text

redact_text("login password=hunter2hunter2 for ann@example.com").value
# login password=[REDACTED:generic-keyword] for ann@example.com

redact_text("login password=hunter2hunter2 for ann@example.com", pii=True).value
# login password=[REDACTED:generic-keyword] for [REDACTED:email]

redact_json({"user": "ann", "api_key": "k-123", "max_tokens": 100}).value
# {'user': 'ann', 'api_key': '[REDACTED:key-context]', 'max_tokens': 100}
```

### Go

```go
import redaction "github.com/droidrun/redaction/go"

text, _ := redaction.RedactText("login password=hunter2hunter2 for ann@example.com", redaction.Options{})
// login password=[REDACTED:generic-keyword] for ann@example.com

text, _ = redaction.RedactText("login password=hunter2hunter2 for ann@example.com", redaction.Options{PII: true})
// login password=[REDACTED:generic-keyword] for [REDACTED:email]

out, _, err := redaction.RedactJSON([]byte(`{"user":"ann","api_key":"k-123","max_tokens":100}`), redaction.Options{})
// {"user":"ann","api_key":"[REDACTED:key-context]","max_tokens":100} <nil>
```

## Modes and options

| Option | What it does | Spec |
|---|---|---|
| `compat` mode | Keeps legacy failure and limit behavior; this release also masks seed phrases. Default in TypeScript. The full tier falls back to the standard rules if it fails. | [§9](spec/SPEC.md#9-tiers-and-modes) |
| `strict` mode | Never returns text that was not scanned; anything it cannot scan becomes a placeholder. Default in Python and Go, an option in TypeScript. | [§9](spec/SPEC.md#9-tiers-and-modes) |
| Standard tier (sync) | The core rules, for logs, spans and hot paths. | [§4](spec/SPEC.md#4-detection) |
| Full tier (async in TypeScript) | The standard rules plus the ported secretlint preset: provider tokens, private keys, connection strings. | [§4.11–4.17](spec/SPEC.md#411-token-full-tier) |
| `pii` | Off by default. This release also redacts cards, IBANs, 00-prefixed and German national phones, IPv6 zone IDs, and OTP codes on either side of code labels, alongside emails, phones and IP addresses. It also redacts IMEIs, MAC addresses, coordinate pairs, labeled postal addresses and dates of birth, and US Social Security numbers. | [§9.5](spec/SPEC.md#95-the-pii-option) |
| Size limits | Text, node and depth limits. Input over a limit becomes `[REDACTED:size-limit]`; the full-tier rules scan the first 2,000,000 characters. | [§9.1](spec/SPEC.md#91-text-standard-tier) |

## Limits

- Detection is based on patterns and key names. It is best effort and not a data-loss-prevention guarantee: a secret in a format no rule knows, or in prose, can be missed.
- With `pii`, an address is found only after a label (`address:`, `Adresse:`), a date of birth only after a label, and a Social Security number only as `AAA-GG-SSSS` or after `SSN`. Names are not detected, and other national IDs are not either.
- Seed phrases split over lines, numbered, or separated by hyphens or nonbreaking spaces may be missed or only partly masked.
- Cards and IBANs grouped with newlines may be missed. `payment for order 4111111111111111` stays visible because `order` suppresses the card rule.
- Compound localized password keys (`DB_PASSWORT`, `neuesPasswort`) and ASCII spellings (`haslo`, `sifre`, `contrasena`) may be missed.
- Input over a size limit is redacted with `[REDACTED:size-limit]` instead of being passed on unscanned. The limits and their defaults are in each package README.
- Known misses are listed in [TypeScript limits](ts/README.md#limits) and [SPEC §15](spec/SPEC.md#15-known-portability-risks).
- Report a miss privately, as described in [`SECURITY.md`](SECURITY.md).

## How it works

- Every rule lives once, as data, in [`spec/`](spec). Each language interprets that data; no rule is written in the packages.
- A differential test runs 19,000+ cases through the TypeScript, Python and Go implementations and requires byte-identical output.
- A ReDoS lint checks every pattern statically and at 100 KB and 1 MB.
- Details are in [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Guides

| Guide | Covers |
| --- | --- |
| [SPEC.md](spec/SPEC.md) | The normative rule spec: grammar, detection, algorithms, modes. |
| [INVENTORY.md](spec/INVENTORY.md) | The secretlint rules and how each was ported. |
| [TypeScript](ts/README.md) | Install, sync and async entry points, options, Docker. |
| [Python](python/README.md) | Install, API, tiers, modes, `pii`. |
| [Go](go/README.md) | Install, API, `slog` handler, tiers. |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release. |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for builds, tests and spec tools, and [RELEASING.md](RELEASING.md) for releases.
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Third-party notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
