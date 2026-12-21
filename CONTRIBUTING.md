# Contributing to logcloak

Thanks for helping! Bug reports, new rules, new country sets, test cases and docs are all welcome.

## Most useful contributions

1. **A missed value or a false positive.** Open an issue with a *synthetic* example line
   (never paste real personal data!), what you expected and what you got.
   Better: add it to `test/mask.test.ts` (`detects and masks` or `avoids false positives`).
2. **A new country.** Add validators to `src/validators.ts`, rules to `src/rules.ts`, a locale key in
   `localeRules`, and tests. National IDs must use their official checksum algorithm when one exists.

## Development setup

Requirements: Node.js 20+ and npm.

```bash
git clone https://github.com/z00mggwp/logcloak.git
cd logcloak
npm install
npm test
npm run lint
npm run typecheck
npm run build
```

`npm run check` runs lint + typecheck + tests, the same as CI.

## Project layout

```
src/validators.ts    checksum / format validators (Luhn, TCKN, IBAN mod-97, IPv4/6, SSN)
src/rules.ts         detection rules and locale presets
src/masker.ts        engine: overlap resolution, styles, maskObject
src/integrations.ts  console, pino, winston adapters (no dependency on those libraries)
test/                vitest tests; integration tests use real pino and winston (dev dependencies)
```

## Ground rules

- **No runtime dependencies.** pino/winston are dev dependencies used only in tests.
- Every rule needs positive tests **and** false-positive tests. Prefer a validator
  (checksum, length table, value ranges) over a looser regex.
- Regexes must not backtrack catastrophically: avoid nested quantifiers on overlapping classes.
- Test data must be synthetic or officially published test values
  (e.g. card `4111 1111 1111 1111`, IBAN `DE89 3704 0044 0532 0130 00`).
- Keep the public API small. Discuss new options or exports in an issue first.

## Pull requests

1. Fork, then create a branch: `git checkout -b feat/short-description`.
2. Make your change with tests; run `npm run check`.
3. Add a line under `## [Unreleased]` in `CHANGELOG.md`.
4. Use a clear title, ideally [Conventional Commits](https://www.conventionalcommits.org) style.
5. Open the PR and fill in the template. A maintainer will review within a few days.

## Releases (maintainers)

We follow [Semantic Versioning](https://semver.org). Note that **detecting more values is a
behaviour change**: new rules enabled by default go in a minor release, never a patch.

1. Move `Unreleased` entries in `CHANGELOG.md` under a new version heading.
2. `npm version patch|minor|major`
3. `git push --follow-tags` — the release workflow publishes to npm with provenance.

## Security

If you find a way that data **escapes masking** in a common setup, please report it privately via
GitHub Security Advisories ("Report a vulnerability") instead of a public issue.

## Code of Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
