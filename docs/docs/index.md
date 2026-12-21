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

All fields are zero-padded and lowercase so HLIDs sort chronologically as plain strings and drop directly into existing UUID storage columns and validators.

### Properties & Tradeoffs

- **Time sortable** in UTC with $10^{-4}$ second resolution (tenths of a millisecond).
- **8 bits of user data** (two lowercase hex characters, default `"00"`).
- **48 bits of entropy** from `secrets.token_hex(6)`, or an optional truncated HMAC-SHA256 signature verified with timing-safe `hmac.compare_digest`.
- **Zero runtime dependencies** (pure Python standard library, Python >= 3.10).
- **Tradeoffs:** Not intended as cryptographic key material; $10^{-4}$s resolution compared to UUIDv7's finer granularity; signing enforces a secret of at least 16 non-whitespace characters.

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

### HMAC-Signed HLIDs

```python
import secrets
from hlid import HLID, hlid

secret = secrets.token_hex(16)
signed = hlid(secret=secret, user_data="ab")

# Reconstruct and verify signature
verified = HLID(signed.hex, secret=secret)
assert verified == signed
assert repr(verified) == f"HLID({verified})s"

# Wrong secret raises ValueError("HLID fails HMAC check.")
HLID(signed.hex, secret=secrets.token_hex(16))
```

### Creating from a Specific `datetime`

```python
from datetime import datetime, timezone
from hlid import HLID

dt = datetime(2024, 11, 5, 11, 8, 52, 520000, tzinfo=timezone.utc)
identifier = HLID.from_datetime(dt, user_data="ff")
assert identifier.datetime == dt
assert identifier.user_data == "ff"
```

### Sorting & Comparison

```python
from hlid import HLID

h1 = HLID()
h2 = HLID()
assert sorted([h2, h1]) == [h1, h2]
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
