# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.2] - 2027-01-01

### Fixed
- Rejected `bool` values for `sequence_start` and `sequence_end` in `HLIDGenerator.__init__` for parity with `HLID.from_int`.
- Updated `README.md` and `docs/docs/index.md` signing guidance to mention `context` domain separation and `HLIDGenerator`, added `test-cov` Makefile alias and docs cache cleanup, aligned `publish.yml` `smoke_command`, and added PSA Intelligence Pte Ltd copyright line in `LICENSE`.

## [0.3.1] - 2026-12-21

### Fixed
- **ci:** Inlined the `publish-pypi` OIDC Trusted Publishing job directly inside `.github/workflows/publish.yml` and switched build/release steps to composable `python-build.yml` and `python-release.yml` callers from `psaintelligence/github-workflows-public@v1.3.0` (fixing the `invalid-publisher` failure caused by PyPI rejecting reusable-workflow `job_workflow_ref` OIDC claims on `v0.3.0`).
- **ci:** Updated `project-tests.yml`, `security.yml`, and `docs.yml` callers to `psaintelligence/github-workflows-public@v1.3.0`.

## [0.3.0] - 2026-12-21

### Breaking Changes
- Passing `user_data` alongside an existing `value` in `HLID(value, user_data=...)` now raises `ValueError` instead of silently discarding `user_data`.

### Added
- `HLIDGenerator` and `hlid_monotonic()` — thread-safe monotonic HLID generator with:
  - Unsigned mode incrementing the 48-bit nonce within the same 100µs tick (advancing timestamp on overflow).
  - Signed sequence mode rotating `user_data` across configurable `sequence_start..sequence_end` (`0..255`) per 100µs tick for unique, shardable signed IDs.
  - Signed fixed-`user_data` mode advancing the timestamp by 100µs on same-tick calls.
- Interop and validation API on `HLID`: `is_signed`, `to_uuid()` / `from_uuid()`, `bytes` / `from_bytes()`, `int` / `from_int()`, `parse()`, `is_valid()`, and `verify()`.
- `bytes` secret support (`>= 16` raw bytes) and optional keyword-only `context: str | bytes = b""` HMAC domain separation (empty default stays backwards-compatible).
- Minimal stdlib CLI (`hlid` console script / `python -m hlid`) with `--version`, `new`, `inspect`, and `verify` (reads secrets from environment variables via `--secret-env`).
- Expanded test suite (`tests/test_07_v03_features.py`).

### Changed
- Added `__slots__ = ("_value", "_is_signed")` and `__getstate__`/`__setstate__` on `HLID` for lower memory usage while preserving `pickle` and `copy` support across Python 3.10–3.14.
- Refactored `HLID.__init__` and `HLID.from_datetime` to eliminate redundant HMAC computation and calendar re-parsing on generation, add an O(1) length guard before `.lower()`, and validate calendar components before HMAC verification on parse.
- Specified explicit encodings (`utf-8` for secret, `ascii` for message) in HMAC-SHA256 generation.
- Updated `README.md` and `docs/docs/index.md` to clarify UUID `8-4-4-4-12` compatibility, security/uniqueness tradeoffs (48-bit truncated HMAC, 100µs signed determinism), replace raw `$10^{-4}$` math with `10<sup>-4</sup>`, and document all `0.3.0` features and CLI examples.
- Migrated all GitHub Actions workflows (`project-tests.yml`, `publish.yml`, `security.yml`, `docs.yml`) to thin callers backed by `psaintelligence/github-workflows-public@v1.2.0` (`python-test.yml`, `python-publish.yml`, `security-python.yml`, `docs-zensical*.yml`) with macOS/Windows cross-platform tests, CycloneDX SBOM, `SHA256SUMS.txt`, SLSA provenance & SBOM attestations, Trivy, CodeQL, and OSSF Scorecard.
- Added `Changelog` URL to `pyproject.toml`.

### Fixed
- `_validate_secret()` / `_normalize_secret()` now enforces at least 16 **non-whitespace** characters for `str` secrets (`len(secret.strip()) < 16`).
- `HLID.__eq__()` now returns `NotImplemented` for non-`HLID` operands so Python's reflected equality protocol works (e.g., `unittest.mock.ANY`).
- `HLID.from_datetime()` now rejects custom naive `tzinfo` subclasses whose `utcoffset(dt)` returns `None`.
- Removed unreachable `subsecond_value > 9999` branch in `HLID.datetime`.

## [0.2.4] - 2026-12-20

### Changed
- Bumped pinned GitHub Actions to releases >=14 days old and added 14-day `cooldown` in `.github/dependabot.yml`.

## [0.2.3] - 2026-12-20

### Added
- Native Zensical documentation site (`docs/zensical.toml`, `docs/pyproject.toml`, `docs.yml` workflow caller).
- Isolated-`uv` `Makefile`, `basedpyright` strict type checking, `ruff` linting/formatting, and GitHub Actions CI/CD (`project-tests.yml`, `publish.yml`, `.github/dependabot.yml`).
- Expanded security and validation test suite (`tests/test_06_security_and_validation.py`).

### Changed
- Hardened HMAC verification with timing-safe `hmac.compare_digest`.
- Hardened format, `user_data`, and empty/short `secret` validation; switched nonce generation to `secrets.token_hex(6)`.
- Fixed zero-padded formatting for years `< 1000`.
- Migrated build backend to `hatchling` and package metadata to `psaintelligence` / `contact@psaintelligence.com` with 14-day `exclude-newer` policy.

## [0.2.2] - 2026-01-05

### Changed
- Release `0.2.2` (followed by `pyproject.toml` structure updates on `dev`).

## [0.1.4] - 2025-02-14

### Changed
- Updated package description and bumped version to `0.1.4`.

## [0.1.3] - 2025-02-14

### Changed
- Bumped version to `0.1.3` and merged `dev` changes.

## [0.1.2] - 2025-02-14

### Added
- Initial public release with `HLID`, `hlid`, documentation, badges, and Python compatibility down to 3.8.
