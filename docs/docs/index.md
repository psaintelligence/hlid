# HLID

[![PyPI](https://img.shields.io/pypi/v/hlid.svg)](https://pypi.org/project/hlid/)
[![Python](https://img.shields.io/pypi/pyversions/hlid.svg)](https://pypi.org/project/hlid/)
[![Tests](https://github.com/psaintelligence/hlid/actions/workflows/project-tests.yml/badge.svg?branch=main)](https://github.com/psaintelligence/hlid/actions/workflows/project-tests.yml)
[![Docs](https://github.com/psaintelligence/hlid/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/psaintelligence/hlid/actions/workflows/docs.yml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/psaintelligence/hlid/blob/main/LICENSE)

**HLID** is a zero-dependency Python library that generates human-readable, UTC time-ordered, lexicographically sortable identifiers in a standard UUID-compatible `8-4-4-4-12` layout.

Authored and maintained by **[PSA Intelligence Pte Ltd](https://www.psaintelligence.com)**.

## Format Overview

```text
20241105-1108-5200-00ff-8fa646f09a7e
^        ^    ^ ^  ^ ^  ^
|        |    | |  | |  |- 12x hex: CSPRNG nonce -or- truncated HMAC-SHA256
|        |    | |  | |- 2x hex: one byte of user-data (2 lowercase hex chars)
|        |    | |+ |- 4x digits: 10^-4 seconds (tenths of a millisecond)
|        |    |- 2x digits: seconds
|        |- 4x digits: hours and minutes (UTC)
|- 8x digits: year, month, and day (UTC)
```

All fields are zero-padded and lowercase so HLIDs sort chronologically as plain strings and fit standard UUID `8-4-4-4-12` (128-bit hex) database columns and generic parsers (such as PostgreSQL `uuid` and Python `uuid.UUID`). Because the version and variant nibbles hold timestamp digits, strict RFC 4122/9562 UUIDv4-only validators will reject HLIDs.

### Properties & Tradeoffs

- **Time sortable** in UTC with 10<sup>-4</sup> second resolution (tenths of a millisecond).
- **8 bits of user data** (two lowercase hex characters, default `"00"`).
- **48 bits of entropy** from `secrets.token_hex(6)`, or an optional truncated HMAC-SHA256 signature verified with timing-safe `hmac.compare_digest`.
- **Zero runtime dependencies** (pure Python standard library, Python >= 3.10).
- **Tradeoffs & Security Considerations:**
    - Not intended as cryptographic key material or session tokens; 10<sup>-4</sup>s resolution compared to UUIDv7's finer granularity.
    - Because the HMAC is truncated to 48 bits (12 hex chars), signing requires at least 16 non-whitespace characters (128 bits recommended) and is suited only for online rate-limited tamper detection, not offline cryptographic proofs.
    - Signed HLIDs are deterministic within the same 100µs tick for identical `user_data`, `secret`, and `context`; use distinct `context` values (or secrets / `user_data` namespaces) across entity types to prevent cross-context replay, and use `HLIDGenerator` when same-tick signed uniqueness is required.

## Installation

```bash
uv add hlid
```

Or with `pip`:

```bash
pip install hlid
```

## Quick Start

### Generating & Inspecting an HLID

```python
from hlid import HLID

identifier = HLID()
print(str(identifier))       # '20250213-1615-0320-9000-723da4092594'
print(identifier.hex)        # '20250213161503209000723da4092594'
print(identifier.datetime)   # datetime(2025, 2, 13, 16, 15, 3, 209000, tzinfo=timezone.utc)
print(identifier.time)       # 1739463303.209
print(identifier.age)        # seconds elapsed since identifier timestamp
print(identifier.user_data)  # '00'
```

### Parsing Existing HLIDs

```python
from hlid import HLID

h1 = HLID()
h2 = HLID(h1.hex)
assert h1 == h2
assert h1() == str(h2)
```

### HMAC-Signed HLIDs (`str` or `bytes` & Domain Separation)

```python
import secrets
from hlid import HLID, hlid

secret = secrets.token_bytes(16)  # str (>=16 non-whitespace chars) or bytes (>=16 bytes)
signed = hlid(secret=secret, user_data="ab", context="orders")

# Reconstruct and verify signature
verified = HLID.parse(signed.hex, secret=secret, context="orders")
assert verified == signed
assert verified.is_signed is True
assert HLID.is_valid(str(signed), secret=secret, context="orders") is True
assert HLID.is_valid(str(signed), secret=secret, context="users") is False
assert HLID.parse(str(signed)).verify(secret, context="orders") is True
```

### Monotonic Generation & Signed Same-Tick Uniqueness

```python
import secrets
from hlid import HLIDGenerator, hlid_monotonic

# Thread-safe unsigned monotonic HLIDs (strict ordering within the same 100us tick)
m1, m2 = hlid_monotonic(), hlid_monotonic()
assert m1 < m2

# Signed sequence mode rotates user_data across 00..ff (up to 256 IDs per 100us tick)
# Use disjoint sequence_start..sequence_end ranges to shard across workers.
gen = HLIDGenerator(secret=secrets.token_bytes(16), context="events")
batch = [gen() for _ in range(300)]
assert len(set(batch)) == 300
assert all(batch[i] < batch[i + 1] for i in range(len(batch) - 1))
```

### UUID, Bytes & Integer Interop

```python
from hlid import HLID

h = HLID(user_data="ab")
assert HLID.from_uuid(h.to_uuid()) == h
assert HLID.from_bytes(h.bytes) == h
assert HLID.from_int(h.int) == h
```

### CLI

```bash
hlid new --monotonic --count 3
hlid new --user-data ab --secret-env HLID_SECRET --context orders
hlid inspect 20250213-1615-0320-90ab-723da4092594 --json
hlid verify 20250213-1615-0320-90ab-723da4092594 --secret-env HLID_SECRET --context orders
```

### Creating from a Specific `datetime`

```python
import secrets
from datetime import datetime, timedelta, timezone
from hlid import HLID

# Non-UTC timezone offsets are converted to UTC
dt = datetime(2024, 11, 5, 16, 8, 52, 520000, tzinfo=timezone(timedelta(hours=5)))
identifier = HLID.from_datetime(dt, user_data="ff")
assert identifier.datetime == datetime(2024, 11, 5, 11, 8, 52, 520000, tzinfo=timezone.utc)
assert identifier.user_data == "ff"

# Signed HLIDs from a specific datetime are deterministic for (dt, user_data, secret)
secret = secrets.token_hex(16)
signed1 = HLID.from_datetime(dt, user_data="ff", secret=secret)
signed2 = HLID.from_datetime(dt, user_data="ff", secret=secret)
assert signed1 == signed2
assert HLID(signed1.hex, secret=secret) == signed1
```

### Sorting, Comparison & Hashability

```python
from datetime import datetime, timezone
from hlid import HLID

# HLIDs have 100us resolution; two unsigned HLIDs in the same tick break ties randomly.
# Using explicit timestamps guarantees deterministic ordering:
h1 = HLID.from_datetime(datetime(2025, 2, 13, 16, 15, 3, 100000, tzinfo=timezone.utc))
h2 = HLID.from_datetime(datetime(2025, 2, 13, 16, 15, 3, 200000, tzinfo=timezone.utc))
assert sorted([h2, h1]) == [h1, h2]

# Hashable: usable in sets and as dict keys
labels = {h1: "first", h2: "second"}
assert labels[HLID(h1.hex)] == "first"
assert len({h1, HLID(str(h1)), h2}) == 2
```

## Development

```bash
make setup       # Create isolated venv and sync dev dependencies
make lint        # Run ruff check and ruff format --check
make typecheck   # Run basedpyright in strict mode
make test        # Run pytest suite
make smoke-wheel # Build wheel and verify install in a throwaway venv
make docs-build  # Build Zensical documentation (--clean --strict)
```
