# Good first issue drafts

Copy each block into a new GitHub issue with the labels shown.
With the GitHub CLI: `gh issue create --title "<title>" --label "good first issue,<label>" --body-file <file>`

---

## 1. Turkish tax number (VKN) rule

**Labels:** `good first issue`, `rule`, `locale:TR`

Add `isVKN()` to `src/validators.ts` (10 digits, official checksum) and a `vkn` rule in the `TR`
set with label `[VKN]`. Tests: valid VKNs, invalid checksums, 10-digit numbers that must stay
(timestamps in seconds such as `1702563123`!). Ship it as **opt-in** first (not in `localeRules.TR`)
and document how to enable it via `rules: [builtinRules.vkn]`.

## 2. German tax ID (Steuer-IdNr) / Spanish DNI-NIE

**Labels:** `good first issue`, `rule`, `locale:EU`

Pick one: German Steuerliche Identifikationsnummer (11 digits, ISO 7064 MOD 11,10) or Spanish
DNI/NIE (8 digits + control letter). Validator + rule + positive and false-positive tests.

## 3. UK National Insurance number and NHS number

**Labels:** `good first issue`, `rule`, `locale:UK`

Create a new `UK` locale with NINO (`AB123456C`, with the official prefix exclusions) and NHS number
(10 digits, mod-11 check). Add `'UK'` to the `Locale` type and the README table.

## 4. Benchmark script

**Labels:** `good first issue`, `performance`

Add `bench/mask.bench.ts` (vitest bench) with: a clean 200-char log line, a line with 5 PII values,
a 100 KB JSON blob, and `maskObject` on a nested request object. Add `npm run bench` and a
"Performance" section to the README with your numbers.

## 5. Bunyan / log4js / Fastify examples

**Labels:** `good first issue`, `documentation`, `integration`

Add `examples/<logger>.ts` showing how to use `createMasker()` with Bunyan (a stream wrapper),
log4js (a layout) or Fastify (its pino instance). No new runtime dependencies — examples only.

## 6. `maskObject` path-based rules

**Labels:** `good first issue`, `enhancement`

Allow `sensitiveKeys` to contain dotted paths such as `'req.headers.cookie'` in addition to key
names. Tests for nested objects and arrays (`'users.*.email'` is a stretch goal).

## 7. Real-world false-positive corpus

**Labels:** `good first issue`, `tests`, `help wanted`

Add `test/fixtures/clean/*.log` with realistic **synthetic** log lines from nginx, Kubernetes,
PostgreSQL, Java stack traces, etc., and a test asserting `mask(line) === line` for each.
Many people can contribute to this one — one PR per log source.

## 8. Python port (`logcloak` on PyPI) with a `logging.Filter`

**Labels:** `help wanted`, `python`, `big`

Port the validators and rules to Python (zero dependencies) and provide a `logging.Filter`
subclass. Start by exporting the test tables to `test/cases.json` so both ports share them —
that alone is a good first PR.

## 9. Credit card: detect 4-4-4-4 groups split across `|` table columns? (investigation)

**Labels:** `question`, `good first issue`

Investigate common log formats where card numbers appear with other separators (`.`, `/`,
no-break spaces) and propose (with tests) whether `isCardNumber` should accept them.

## 10. Translate the README

**Labels:** `good first issue`, `documentation`

Add `docs/README.tr.md` (or another language) and link it at the top of the README.
