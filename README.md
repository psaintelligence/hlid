# HLID

[![PyPI](https://img.shields.io/pypi/v/hlid.svg)](https://pypi.org/project/hlid/)
[![Python](https://img.shields.io/pypi/pyversions/hlid.svg)](https://pypi.org/project/hlid/)
[![Tests](https://github.com/psaintelligence/hlid/actions/workflows/project-tests.yml/badge.svg?branch=main)](https://github.com/psaintelligence/hlid/actions/workflows/project-tests.yml)
[![Docs](https://github.com/psaintelligence/hlid/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/psaintelligence/hlid/actions/workflows/docs.yml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/psaintelligence/hlid/blob/main/LICENSE)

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
* Can be stored in standard UUID `8-4-4-4-12` (128-bit hex) columns and parsed by generic UUID parsers (e.g., PostgreSQL `uuid`, Python `uuid.UUID`); note that version/variant nibbles carry timestamp digits, so strict RFC 4122/9562 UUIDv4-only validators will reject HLIDs
* Pure Python standard library (zero runtime dependencies, Python >= 3.10)

With all good things there are tradeoffs:

* These values are not cryptographically secure for inputs into strong crypto routines or session tokens.
* HLID can provide at best tenth-of-millisecond (10^-4s) time resolution, whereas UUIDv7 provides finer sub-millisecond granularity.
* Because the HMAC is truncated to 48 bits (12 hex chars), signing requires a secret of at least 16 non-whitespace characters (128 bits recommended) and is suitable only for online rate-limited tamper detection — not offline cryptographic proofs.
* Signed HLIDs are deterministic within the same 100µs tick for identical `user_data`, `secret`, and `context`; use distinct `context` values (or secrets / `user_data` namespaces) across entity types to prevent cross-context replay, and use `HLIDGenerator` when same-tick signed uniqueness is required.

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

### Example: HMAC signed HLIDs (`str` or `bytes` secrets and domain separation)

```python
>>> from hlid import hlid, HLID
>>> import secrets

>>> secret = secrets.token_bytes(16)  # str (>=16 non-whitespace chars) or bytes (>=16 bytes)
>>> hlid_signed = hlid(secret=secret, context="orders")

>>> print(hlid_signed.is_signed)
True

>>> hlid_test = HLID.parse(hlid_signed.hex, secret=secret, context="orders")
>>> assert hlid_test == hlid_signed
>>> assert HLID.is_valid(str(hlid_signed), secret=secret, context="orders") is True
>>> assert HLID.is_valid(str(hlid_signed), secret=secret, context="users") is False
>>> assert HLID.parse(str(hlid_signed)).verify(secret, context="orders") is True

>>> bad_secret = secrets.token_hex(16)
>>> HLID(hlid_signed.hex, secret=bad_secret, context="orders")
Traceback (most recent call last):
  File "<stdin>", line 1, in <module>
  ...
ValueError: HLID fails HMAC check.
```

### Example: Monotonic generation & signed same-tick uniqueness

```python
>>> import secrets
>>> from hlid import HLIDGenerator, hlid_monotonic

>>> # Thread-safe unsigned monotonic HLIDs (strict ordering within the same 100us tick)
>>> m1, m2 = hlid_monotonic(), hlid_monotonic()
>>> assert m1 < m2

>>> # Signed sequence mode rotates user_data across 00..ff (up to 256 IDs per 100us tick)
>>> # Assign disjoint sequence_start..sequence_end ranges to shard across workers.
>>> gen = HLIDGenerator(secret=secrets.token_bytes(16), context="events")
>>> batch = [gen() for _ in range(300)]
>>> assert len(set(batch)) == 300
>>> assert all(batch[i] < batch[i + 1] for i in range(len(batch) - 1))
```

### Example: UUID, bytes, and int interoperability

```python
>>> from hlid import HLID

>>> h = HLID(user_data="ab")
>>> assert HLID.from_uuid(h.to_uuid()) == h
>>> assert HLID.from_bytes(h.bytes) == h
>>> assert HLID.from_int(h.int) == h
```

### Example: CLI

```bash
hlid new --monotonic --count 3
hlid new --user-data ab --secret-env HLID_SECRET --context orders
hlid inspect 20250213-1615-0320-90ab-723da4092594 --json
hlid verify 20250213-1615-0320-90ab-723da4092594 --secret-env HLID_SECRET --context orders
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

### Example: Sorting, comparison, and hashability

```python
>>> from datetime import datetime, timezone
>>> from hlid import HLID

>>> # Deterministic chronological sorting (HLIDs have 100us resolution;
>>> # two unsigned HLIDs created in the same tick break ties randomly)
>>> hlid1 = HLID.from_datetime(datetime(2025, 2, 13, 16, 15, 3, 100000, tzinfo=timezone.utc))
>>> hlid2 = HLID.from_datetime(datetime(2025, 2, 13, 16, 15, 3, 200000, tzinfo=timezone.utc))
>>> hlid3 = HLID.from_datetime(datetime(2025, 2, 13, 16, 15, 3, 300000, tzinfo=timezone.utc))

>>> assert hlid1 < hlid2 < hlid3
>>> assert sorted([hlid3, hlid1, hlid2]) == [hlid1, hlid2, hlid3]

>>> # Callable shorthand returns the formatted string value
>>> assert hlid1() == str(hlid1)

>>> # Hashable: usable in sets and as dict keys
>>> labels = {hlid1: "first", hlid2: "second"}
>>> assert labels[HLID(hlid1.hex)] == "first"
>>> assert len({hlid1, HLID(str(hlid1)), hlid2}) == 2
```

### Example: Creating HLIDs from specific datetimes

```python
>>> import secrets
>>> from datetime import datetime, timedelta, timezone
>>> from hlid import HLID

>>> # Create HLID for a specific point in time (non-UTC offsets convert to UTC)
>>> dt = datetime(2024, 11, 5, 16, 8, 52, 520000, tzinfo=timezone(timedelta(hours=5)))
>>> identifier = HLID.from_datetime(dt, user_data="ab")
>>> print(identifier.datetime)
2024-11-05 11:08:52.520000+00:00
>>> print(identifier.user_data)
ab

>>> # Signed HLIDs from a specific datetime are deterministic for (dt, user_data, secret)
>>> secret = secrets.token_hex(16)
>>> signed1 = HLID.from_datetime(dt, user_data="ab", secret=secret)
>>> signed2 = HLID.from_datetime(dt, user_data="ab", secret=secret)
>>> assert signed1 == signed2
>>> assert HLID(signed1.hex, secret=secret) == signed1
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
