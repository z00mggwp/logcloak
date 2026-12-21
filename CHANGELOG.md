# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Enabling a new detection rule by default is released as a **minor** version.

## [Unreleased]

## [0.1.0] - 2026-12-21

### Added

- `mask()`, `maskObject()`, `detect()` and `createMasker()`.
- Core rules: email, credit card (Luhn + issuer prefix), IPv4, IPv6, API keys of common providers,
  JWT, PEM private keys, Bearer/Basic tokens, URL credentials, `key=value` secrets.
- Locale rule sets: `TR` (T.C. Kimlik No with checksum, Turkish phones, IBAN), `EU` (IBAN with
  mod-97 and country lengths, international phones), `US` (SSN, NANP phones).
- Styles: `label`, `partial`, `full`, custom function; per-rule styles; allow list; custom rules.
- `createVault()`: reversible placeholders for LLM prompts (`cloak` / `uncloak`, deep object variants).
- Integrations: `patchConsole()`, `pinoMask()`, `winstonMask()`.

[Unreleased]: https://github.com/z00mggwp/logcloak/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/z00mggwp/logcloak/releases/tag/v0.1.0
