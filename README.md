# HLID

[![PyPI](https://img.shields.io/pypi/v/hlid.svg)](https://pypi.org/project/hlid/)
[![Python](https://img.shields.io/pypi/pyversions/hlid.svg)](https://pypi.org/project/hlid/)
[![Tests](https://github.com/psaintelligence/hlid/actions/workflows/project-tests.yml/badge.svg?branch=main)](https://github.com/psaintelligence/hlid/actions/workflows/project-tests.yml)
[![Docs](https://github.com/psaintelligence/hlid/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/psaintelligence/hlid/actions/workflows/docs.yml)
[![License](https://img.shields.io/github/license/psaintelligence/hlid.svg)](https://github.com/psaintelligence/hlid/blob/main/LICENSE)

Authored and maintained by **[PSA Intelligence Pte Ltd](https://www.psaintelligence.com)** — full documentation at **[psaintelligence.github.io/hlid](https://psaintelligence.github.io/hlid/)**.

The HLID is a zero-dependency, human-readable, lexicographically sortable identifier that borrows similar concepts from:

* ULID (Universally-Unique, Lexicographically-Sortable Identifier) — [github.com/ulid/spec](https://github.com/ulid/spec)
* UUIDv7 (Time-ordered UUID with millisecond precision) — [RFC 9562](https://www.rfc-editor.org/rfc/rfc9562.html#name-uuid-version-7)

HLIDs have the following properties:

* Time sortable
* Human readable in UTC timezone
* 10^-4 seconds time resolution (tenth of a millisecond)
* 8 bits of user-data (two lowercase hex chars)
* 48 bits of CSPRNG nonce (`secrets.token_hex(6)`); optionally derived from a truncated HMAC-SHA256 (12x hex chars)
* Can be swapped with UUID-type or ULID-type values
* Pure Python standard library (zero runtime dependencies, Python >= 3.10)

With all good things there are tradeoffs:

* These values are not cryptographically secure for inputs into strong crypto routines.
* HLID can provide at best tenth-of-millisecond time resolution, whereas UUIDv7 provides finer sub-millisecond granularity.
* Because the HMAC is truncated, a larger secret value is enforced (at least 16 non-whitespace characters / 128 bits recommended).

For example, an HLID value:

```text
    20241105-1108-5200-00ff-8fa646f09a7e
    ^        ^    ^ ^  ^ ^  ^
    |        |    | |  | |  |- 12x hex: nonce-value -or- hmac-value
    |        |    | |  | |- 2x hex: one byte of user-data; 2x hex chars
    |        |    | |+ |- 4x digits: 10^-4 seconds; tenth of millisecond
    |        |    |- 2x digits: seconds
    |        |- 4x digits: hours and minutes
    |- 8x digits: year and month and day

    All values are zero-padded when required.
```

## Install

```bash
uv add hlid
```

Or with `pip`:

```bash
pip install hlid
```

## Usage

### Example: HLID attributes

```python
>>> from hlid import HLID
>>> identifier = HLID()

>>> print(str(identifier))
20250213-1615-0320-9000-723da4092594

>>> print(f"{identifier.hex=}")
identifier.hex='20250213161503209000723da4092594'

>>> print(f"{identifier.age=}")
identifier.age=0.000799

>>> print(f"{identifier.time=}")
identifier.time=1739463303.209

>>> print(f"{identifier.datetime=}")
identifier.datetime=datetime.datetime(2025, 2, 13, 16, 15, 3, 209000, tzinfo=datetime.timezone.utc)
```

### Example: Handle existing HLID values

```python
>>> from hlid import HLID

>>> hlid1 = HLID()
>>> hlid2 = HLID(hlid1.hex)
>>> assert hlid1.hex == hlid2.hex
```

### Example: HMAC signed HLIDs

```python
>>> from hlid import hlid, HLID
>>> import secrets

>>> secret = secrets.token_hex(16)
>>> hlid_signed = hlid(secret=secret)

>>> print(hlid_signed)
20250213-1613-0211-8000-c199fc3695c5

>>> hlid_test = HLID(hlid_signed.hex, secret=secret)
>>> print(hlid_test)
20250213-1613-0211-8000-c199fc3695c5

>>> bad_secret = secrets.token_hex(16)
>>> HLID(hlid_signed.hex, secret=bad_secret)
Traceback (most recent call last):
  File "<stdin>", line 1, in <module>
  File "<site-packages>/hlid/__init__.py", line 106, in __init__
    raise ValueError("HLID fails HMAC check.")
ValueError: HLID fails HMAC check.
```

### Example: User data byte

```python
>>> from hlid import HLID

>>> # Create HLID with custom user data
>>> identifier = HLID(user_data="ff")
>>> print(f"{identifier.user_data=}")
identifier.user_data='ff'

>>> # Extract user data from existing HLID
>>> existing = HLID("20250213-1615-0320-90ff-723da4092594")
>>> print(f"{existing.user_data=}")
existing.user_data='ff'
```

### Example: Sorting and comparison

```python
>>> from hlid import HLID

>>> # HLIDs are lexicographically sortable
>>> hlid1 = HLID()
>>> hlid2 = HLID()
>>> hlid3 = HLID()

>>> assert hlid1 < hlid2 < hlid3
>>> sorted_hlids = sorted([hlid3, hlid1, hlid2])
>>> assert sorted_hlids == [hlid1, hlid2, hlid3]
```

### Example: Creating HLIDs from specific datetimes

```python
>>> from hlid import HLID
>>> from datetime import datetime, timezone

>>> # Create HLID for a specific point in time
>>> dt = datetime(2024, 11, 5, 11, 8, 52, 520000, tzinfo=timezone.utc)
>>> identifier = HLID.from_datetime(dt)
>>> print(identifier)
20241105-1108-5252-0000-c8f3a1b2d4e5

>>> print(f"{identifier.datetime=}")
identifier.datetime=datetime.datetime(2024, 11, 5, 11, 8, 52, 520000, tzinfo=datetime.timezone.utc)
```

## Development & Testing

This repository uses isolated `uv` virtual environments via the `Makefile`:

```bash
make setup        # Create isolated venv and sync dev dependencies
make lint         # Run ruff lint and format checks
make typecheck    # Run basedpyright in strict mode
make test         # Run pytest suite
make smoke-wheel  # Build wheel and verify import in a throwaway venv
make docs-build   # Build Zensical documentation (--clean --strict)
```

## License

Licensed under the **MIT License** — see [LICENSE](LICENSE).
