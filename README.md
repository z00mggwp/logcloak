> **Note:** This project is no longer actively developed. The code and releases stay available.

# logcloak

[![CI](https://github.com/z00mggwp/logcloak/actions/workflows/ci.yml/badge.svg)](https://github.com/z00mggwp/logcloak/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/logcloak.svg)](https://www.npmjs.com/package/logcloak)
![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

**Keep personal data and secrets out of your logs — and out of your LLM prompts.** GDPR / KVKK / CCPA friendly.

```ts
import { mask } from 'logcloak';

mask('user ali@example.com paid with 4111 1111 1111 1111 from 192.168.1.10, tc 10000000146');
// 'user [EMAIL] paid with [CARD] from [IP], tc [TCKN]'
```

- **Zero dependencies**, works in Node ≥18, Bun, Deno, browsers and edge runtimes
- **Validated, not just regex**: card numbers pass Luhn + issuer prefix, IBANs pass mod-97 + the
  official length for their country, Turkish IDs pass the T.C. Kimlik checksum, SSNs pass range
  rules, IPs are range-checked — so order IDs, timestamps, UUIDs and hashes stay readable
- **Country rule sets**: `TR`, `EU`, `US` — plus your own rules
- **Secrets**: OpenAI and other LLM keys, GitHub, GitLab, Slack, AWS, Google, Stripe, npm, Hugging Face,
  SendGrid keys, JWTs, `Bearer` tokens, private keys, `password=...`, `postgres://user:pass@...`
- **LLM-safe prompts**: reversibly replace PII with placeholders before calling OpenAI,
  Gemini or a local model, then restore the real values in the answer
- **Drop-in for loggers**: `console`, **pino**, **winston**
- **Deep object masking** with key-based redaction (`password`, `authorization`, `cookie`, ...)

## Install

```bash
npm install logcloak
```

## Quick start

```ts
import { createMasker } from 'logcloak';

// Compile once, reuse for every log line.
const masker = createMasker({
  locales: ['TR', 'EU'],          // default: ['TR', 'EU', 'US']
  style: 'label',                 // 'label' | 'partial' | 'full' | (value, rule) => string
  styles: { email: 'partial' },   // per-rule overrides
  allow: ['support@acme.com'],    // never mask these
});

masker.mask('İletişim: ayse@firma.com.tr, +90 532 123 45 67, TR33 0006 1005 1978 6457 8413 26');
// 'İletişim: a***@firma.com.tr, [PHONE], [IBAN]'

masker.maskObject({
  user: { email: 'ali@example.com' },
  headers: { authorization: 'Bearer abc', 'x-api-key': 'k' },
  note: 'server 10.0.0.7',
});
// { user: { email: 'a***@example.com' }, headers: { authorization: '[REDACTED]', 'x-api-key': '[REDACTED]' }, note: 'server [IP]' }
```

## LLM prompts: cloak → model → uncloak

Customer data should not leave your servers just because you call an LLM. A **vault** swaps every
detected value for a stable placeholder, and swaps them back in the model's answer:

```ts
import { createVault } from 'logcloak';

const vault = createVault({ locales: ['TR'] }); // one vault per conversation

const messages = vault.cloakObject([
  { role: 'user', content: 'Müşteri ali@example.com, TC 10000000146. Ona bir özür e-postası yaz.' },
]);
// content: 'Müşteri [EMAIL_1], TC [TCKN_1]. Ona bir özür e-postası yaz.'

const answer = await llm.chat(messages);             // the model only ever sees placeholders
const reply = vault.uncloak(answer.text);            // '[EMAIL_1]' -> 'ali@example.com'
```

- The same value always gets the same placeholder, so the model can reason about it ("[EMAIL_1] wrote twice").
- Works with any provider and any message shape (`cloakObject` / `uncloakObject` walk nested objects).
- Placeholders the model invents (`[EMAIL_9]`) are left untouched; keys like `password` are still redacted irreversibly.
- `vault.entries` holds the real values — keep it in memory, never log it.

## Logger integrations

### console

```ts
import { patchConsole } from 'logcloak';

const restore = patchConsole({ locales: ['US'] });
console.log('ssn %s', '123-45-6789'); // ssn [SSN]
restore(); // back to the original console
```

### pino

```ts
import pino from 'pino';
import { pinoMask } from 'logcloak';

const logger = pino({ ...pinoMask({ locales: ['EU'] }), level: 'info' });
logger.info({ user: { email: 'a@b.io' }, token: 'x' }, 'login from 10.0.0.1');
// {"level":30,...,"user":{"email":"[EMAIL]"},"token":"[REDACTED]","msg":"login from [IP]"}
```

Masks the message, merged objects, errors and `logger.child()` bindings (via pino's `streamWrite` hook, pino ≥ 8.11).

### winston

```ts
import winston from 'winston';
import { winstonMask } from 'logcloak';

const logger = winston.createLogger({
  format: winston.format.combine(winstonMask(), winston.format.splat(), winston.format.json()),
  transports: [new winston.transports.Console()],
});
```

Put `winstonMask()` **first** in `combine(...)`.

## What is detected

| Rule (`name`)        | Label           | Locale | How false positives are avoided                         |
| -------------------- | --------------- | ------ | ------------------------------------------------------- |
| `email`              | `[EMAIL]`       | core   | file names like `icon@2x.png` are ignored               |
| `credit_card`        | `[CARD]`        | core   | 13–19 digits, issuer prefix, Luhn, consistent separators |
| `ipv4`, `ipv6`       | `[IP]`          | core   | octet ranges; `v1.2.3.4`, `1.2.3.4.5`, times, MACs ignored |
| `api_key`            | `[SECRET]`      | core   | well-known provider prefixes                            |
| `jwt`                | `[JWT]`         | core   | `eyJ….eyJ….…` structure                                 |
| `private_key`        | `[PRIVATE_KEY]` | core   | PEM block                                               |
| `bearer`             | `[SECRET]`      | core   | only the token after `Bearer`/`Basic`                   |
| `url_credentials`    | `[SECRET]`      | core   | only the password in `scheme://user:pass@host`          |
| `secret_assignment`  | `[SECRET]`      | core   | only the value in `password=…`, `"api_key": "…"`, `?token=…` |
| `tckn`               | `[TCKN]`        | TR     | official T.C. Kimlik No checksum (~1% random-hit rate)  |
| `phone_tr`           | `[PHONE]`       | TR     | needs `+90`/`0` prefix or separators                    |
| `iban`               | `[IBAN]`        | TR, EU | country length table + ISO 7064 mod-97                  |
| `phone_intl`         | `[PHONE]`       | EU     | `+` prefix, 8–15 digits                                 |
| `ssn`                | `[SSN]`         | US     | `AAA-GG-SSSS` with valid ranges                         |
| `phone_us`           | `[PHONE]`       | US     | NANP ranges, separators required                        |

Use `detect(text)` to see what would be masked (rule, value, position) — handy for audits.

## Styles

| Style      | `ali@example.com`  | `4111 1111 1111 1111`  | `TR33 0006 …26`     |
| ---------- | ------------------ | ---------------------- | ------------------- |
| `label`    | `[EMAIL]`          | `[CARD]`               | `[IBAN]`            |
| `partial`  | `a***@example.com` | `**** **** **** 1111`  | `TR** **** … 1326`  |
| `full`     | `***************`  | `*******************`  | `*****…`            |
| function   | anything you return — e.g. a salted hash to correlate users without storing emails |

```ts
import { createHash } from 'node:crypto';
const masker = createMasker({
  styles: { email: (v) => 'user_' + createHash('sha256').update(SALT + v).digest('hex').slice(0, 10) },
});
```

## Custom rules

```ts
import { createMasker, type Rule } from 'logcloak';

const orderId: Rule = { name: 'order_id', label: 'ORDER', pattern: /\bORD-\d{6}\b/ };

// Only the named group `v` is masked:
const session: Rule = { name: 'session', pattern: /sid=(?<v>[a-f0-9]{32})/ };

// Add a validator to cut false positives:
const vkn: Rule = {
  name: 'vkn',
  pattern: /(?<!\d)\d{10}(?!\d)/,
  validate: (v) => myVknChecksum(v),
  priority: 1, // wins over overlapping lower-priority rules
};

const masker = createMasker({ rules: [orderId, session, vkn], disable: ['ipv4'] });
```

## API

- `mask(text, options?)` → `string`
- `maskObject(value, options?)` → deep copy with strings masked and sensitive keys redacted
- `detect(text, options?)` → `{ rule, value, start, end }[]`
- `createMasker(options)` → `{ mask, maskObject, maskValue, detect, createVault }` (use this on hot paths)
- `createVault(options?)` → `{ cloak, uncloak, cloakObject, uncloakObject, entries }`
- `patchConsole(maskerOrOptions?, target = console)` → `restore()`
- `pinoMask(maskerOrOptions?)` → pino options
- `winstonMask(maskerOrOptions?)` → winston format
- Validators: `luhn`, `isCardNumber`, `isTCKN`, `isIBAN`, `isIPv4`, `isIPv6`, `isSSN`

| Option          | Default                     | Description                                    |
| --------------- | --------------------------- | ---------------------------------------------- |
| `locales`       | `['TR','EU','US']`          | country rule sets                              |
| `rules`         | `[]`                        | extra rules                                    |
| `disable`       | `[]`                        | rule names to turn off                         |
| `style`         | `'label'`                   | default replacement style                      |
| `styles`        | `{}`                        | per-rule styles                                |
| `allow`         | `[]`                        | strings/regexes never masked                   |
| `sensitiveKeys` | `DEFAULT_SENSITIVE_KEYS`    | keys always redacted by `maskObject` (case, `-`, `_` ignored) |
| `redactedText`  | `'[REDACTED]'`              | replacement for sensitive keys                 |
| `maxDepth`      | `10`                        | max depth for `maskObject`                     |

## Limitations

Masking is a safety net, not a guarantee. Pattern-based detection cannot find names, street
addresses or free-form personal data, and no rule set is perfect. Avoid logging personal data in
the first place; use `logcloak` to catch what slips through.

## Contributing

New country rule sets and false-positive reports are especially welcome.
See [CONTRIBUTING.md](CONTRIBUTING.md) and [`good first issue`](https://github.com/z00mggwp/logcloak/labels/good%20first%20issue)s.

## License

[MIT](LICENSE)
