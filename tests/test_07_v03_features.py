import hashlib
import hmac
import json
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from hlid import HLID, HLIDGenerator, __version__, hlid, hlid_monotonic
from hlid.__main__ import main


def test_monotonic_generator_unsigned_burst() -> None:
    """Unsigned HLIDGenerator guarantees strict lexicographic ordering in rapid bursts."""
    gen = HLIDGenerator(user_data="0a")
    items = [gen() for _ in range(500)]
    assert len(set(items)) == 500
    assert all(items[i] < items[i + 1] for i in range(len(items) - 1))
    assert all(item.user_data == "0a" and not item.is_signed for item in items)


def test_monotonic_generator_nonce_overflow_advances_tick() -> None:
    """Overflowing the 48-bit nonce bumps the timestamp by 100us."""
    gen = HLIDGenerator()
    first = gen.next()
    nonce_attr = "_last_nonce"
    setattr(gen, nonce_attr, (1 << 48) - 1)
    second = gen.next()
    assert second > first
    assert second.datetime >= first.datetime + timedelta(microseconds=100)


def test_monotonic_generator_handles_clock_rollback() -> None:
    """Backwards system clock jumps must not break monotonicity."""
    t_future = datetime(2030, 1, 1, 12, 0, 0, 500000, tzinfo=timezone.utc)
    gen = HLIDGenerator()
    dt_attr = "_last_dt"
    nonce_attr = "_last_nonce"
    setattr(gen, dt_attr, t_future)
    setattr(gen, nonce_attr, 42)
    nxt = gen.next()
    assert nxt.datetime >= t_future
    if nxt.datetime == t_future:
        assert nxt.hex.endswith("00000000002b")


def test_generator_rejects_bool_sequence_bounds() -> None:
    """HLIDGenerator rejects bool values for sequence_start/sequence_end."""
    with pytest.raises(ValueError, match="sequence_start"):
        HLIDGenerator(sequence_start=True)
    with pytest.raises(ValueError, match="sequence_start"):
        HLIDGenerator(sequence_end=False)


def test_monotonic_generator_thread_safe() -> None:
    """Concurrent threads sharing one HLIDGenerator emit strictly unique IDs."""
    gen = HLIDGenerator()
    results: list[HLID] = []
    lock = threading.Lock()

    def worker() -> None:
        batch = [gen.next() for _ in range(100)]
        with lock:
            results.extend(batch)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(results) == 400
    assert len(set(results)) == 400


def test_hlid_monotonic_helper() -> None:
    """Module-level hlid_monotonic() emits strictly increasing unsigned HLIDs."""
    items = [hlid_monotonic() for _ in range(100)]
    assert all(items[i] < items[i + 1] for i in range(len(items) - 1))


def test_is_signed_property() -> None:
    """is_signed reflects whether an HLID was generated or verified with a secret."""
    secret = secrets.token_bytes(16)
    unsigned = HLID()
    assert unsigned.is_signed is False

    signed = HLID(secret=secret)
    assert signed.is_signed is True
    assert HLID(str(signed)).is_signed is False
    assert HLID.parse(signed.hex, secret=secret).is_signed is True

    dt = datetime(2025, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    assert HLID.from_datetime(dt).is_signed is False
    assert HLID.from_datetime(dt, secret=secret).is_signed is True


def test_uuid_bytes_int_roundtrips_and_errors() -> None:
    """to_uuid/from_uuid, bytes/from_bytes, and int/from_int round-trip and validate inputs."""
    secret = secrets.token_bytes(32)
    h = HLID(secret=secret, user_data="ef")

    as_uuid = h.to_uuid()
    assert isinstance(as_uuid, uuid.UUID)
    assert HLID.from_uuid(as_uuid, secret=secret) == h
    assert HLID.from_uuid(as_uuid, secret=secret).is_signed is True

    with pytest.raises(ValueError, match="HLID invalid value"):
        _ = HLID.from_uuid(uuid.uuid4())

    raw_bytes = h.bytes
    assert len(raw_bytes) == 16
    assert HLID.from_bytes(raw_bytes, secret=secret) == h
    with pytest.raises(ValueError, match="exactly 16 bytes"):
        _ = HLID.from_bytes(b"\x00" * 15)
    with pytest.raises(ValueError, match="exactly 16 bytes"):
        _ = HLID.from_bytes(b"\x00" * 17)

    as_int = h.int
    assert 0 <= as_int < (1 << 128)
    assert HLID.from_int(as_int, secret=secret) == h
    for bad_int in (-1, 1 << 128, True, False):
        with pytest.raises(ValueError, match="between 0 and 2\\^128 - 1"):
            _ = HLID.from_int(bad_int)


def test_parse_is_valid_and_verify() -> None:
    """parse(), is_valid(), and verify() enforce format, secret length, and context."""
    secret = secrets.token_hex(16)
    other = secrets.token_hex(16)
    signed = HLID(secret=secret, user_data="12", context="orders")

    assert HLID.parse(signed.hex, secret=secret, context="orders") == signed
    assert HLID.is_valid(str(signed)) is True
    assert HLID.is_valid(str(signed), secret=secret, context="orders") is True
    assert HLID.is_valid(str(signed), secret=secret, context="users") is False
    assert HLID.is_valid(str(signed), secret=other, context="orders") is False
    assert HLID.is_valid("not-an-hlid") is False

    # Short secret fails loudly even inside is_valid()
    with pytest.raises(ValueError, match="HLID secret too short"):
        _ = HLID.is_valid(str(signed), secret="short")

    unsigned_view = HLID.parse(str(signed))
    assert unsigned_view.is_signed is False
    assert unsigned_view.verify(secret, context="orders") is True
    assert unsigned_view.is_signed is False  # verify() does not mutate state
    assert unsigned_view.verify(secret, context="users") is False
    assert unsigned_view.verify(other, context="orders") is False
    with pytest.raises(ValueError, match="HLID secret too short"):
        _ = unsigned_view.verify("short")


def test_reject_conflicting_value_and_user_data() -> None:
    """Breaking change in 0.3.0: passing user_data with an existing value raises ValueError."""
    existing = str(HLID(user_data="ab"))
    with pytest.raises(ValueError, match="Cannot specify user_data when parsing"):
        _ = HLID(existing, user_data="00")
    with pytest.raises(ValueError, match="Cannot specify user_data when parsing"):
        _ = HLID(existing, user_data="ab")


def test_bytes_secrets_and_context_domain_separation() -> None:
    """bytes secrets enforce >=16 bytes and empty context stays backward-compatible."""
    key = secrets.token_bytes(16)
    dt = datetime(2025, 6, 15, 10, 20, 30, 450000, tzinfo=timezone.utc)

    # Empty context matches raw HMAC-SHA256 over the ASCII prefix
    h_empty = HLID.from_datetime(dt, user_data="ab", secret=key)
    prefix, sig = str(h_empty).rsplit("-", 1)
    expected = hmac.new(key, msg=prefix.encode("ascii"), digestmod=hashlib.sha256).hexdigest()[:12]
    assert sig == expected

    # Non-empty context produces distinct HMAC for str and bytes representations
    h_ctx_str = HLID.from_datetime(dt, user_data="ab", secret=key, context="invoices")
    h_ctx_bytes = HLID.from_datetime(dt, user_data="ab", secret=key, context=b"invoices")
    assert h_ctx_str == h_ctx_bytes
    assert h_ctx_str != h_empty
    assert h_ctx_str.verify(key, context="invoices") is True
    assert h_ctx_str.verify(key, context="orders") is False
    assert h_ctx_str.verify(key) is False

    # Short bytes secret rejected everywhere
    short = b"x" * 15
    with pytest.raises(ValueError, match="16 bytes or longer"):
        _ = HLID(secret=short)
    with pytest.raises(ValueError, match="16 bytes or longer"):
        _ = hlid(secret=short)
    with pytest.raises(ValueError, match="16 bytes or longer"):
        _ = HLID.from_datetime(dt, secret=short)
    with pytest.raises(ValueError, match="16 bytes or longer"):
        _ = HLID.parse(str(h_empty), secret=short)
    with pytest.raises(ValueError, match="16 bytes or longer"):
        _ = HLIDGenerator(secret=short)


def test_signed_generator_sequence_and_sharding() -> None:
    """Signed HLIDGenerator rotates user_data across sequence_start..sequence_end and handles rollover."""
    secret = secrets.token_bytes(16)
    gen = HLIDGenerator(secret=secret, context="events")
    items = [gen.next() for _ in range(300)]
    assert len(set(items)) == 300
    assert all(items[i] < items[i + 1] for i in range(len(items) - 1))
    assert all(item.is_signed and item.verify(secret, context="events") for item in items)

    # Disjoint worker shards never collide even in the same tick
    shard_a = HLIDGenerator(secret=secret, sequence_start=0, sequence_end=127)
    shard_b = HLIDGenerator(secret=secret, sequence_start=128, sequence_end=255)
    batch_a = [shard_a.next() for _ in range(140)]
    batch_b = [shard_b.next() for _ in range(140)]
    assert set(batch_a).isdisjoint(set(batch_b))
    assert all(int(h.user_data, 16) <= 127 for h in batch_a)
    assert all(int(h.user_data, 16) >= 128 for h in batch_b)

    # Invalid bounds rejected
    for start, end in ((-1, 10), (10, 5), (0, 256)):
        with pytest.raises(ValueError, match="0 <= start <= end <= 255"):
            _ = HLIDGenerator(secret=secret, sequence_start=start, sequence_end=end)


def test_signed_generator_fixed_user_data() -> None:
    """Signed HLIDGenerator with fixed user_data preserves the byte and bumps tick on same-tick calls."""
    secret = secrets.token_hex(16)
    gen = HLIDGenerator(secret=secret, user_data="fe")
    items = [gen.next() for _ in range(5)]
    assert all(item.user_data == "fe" and item.is_signed for item in items)
    assert all(items[i] < items[i + 1] for i in range(len(items) - 1))
    assert all(item.verify(secret) for item in items)


def test_cli_version_new_inspect_verify(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """CLI supports --version, new, inspect, and verify with secrets read from environment variables."""
    with pytest.raises(SystemExit) as exc:
        _ = main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out

    secret = secrets.token_hex(16)
    monkeypatch.setenv("HLID_TEST_SECRET", secret)

    # default `hlid new` (non-monotonic, current UTC time)
    rc = main(["new"])
    assert rc == 0
    default_created = capsys.readouterr().out.strip()
    assert HLID.is_valid(default_created)

    # new with --datetime (Z suffix) and --secret-env and --context
    rc = main(
        [
            "new",
            "--datetime",
            "2025-02-13T16:15:03.209000Z",
            "--user-data",
            "ab",
            "--secret-env",
            "HLID_TEST_SECRET",
            "--context",
            "cli",
        ]
    )
    assert rc == 0
    created = capsys.readouterr().out.strip()
    assert created.startswith("20250213-1615-0320-90ab-")

    # new with naive --datetime (assumed UTC) and --hex and --count
    rc = main(["new", "--datetime", "2025-02-13T16:15:03", "--count", "2", "--hex"])
    assert rc == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 2 and all(len(line) == 32 for line in lines)

    # new --monotonic
    rc = main(["new", "--monotonic", "--count", "3"])
    assert rc == 0
    mono = capsys.readouterr().out.strip().splitlines()
    assert len(mono) == 3 and mono[0] < mono[1] < mono[2]

    # new invalid flag combinations
    assert main(["new", "--count", "0"]) == 2
    assert main(["new", "--monotonic", "--datetime", "2025-01-01T00:00:00Z"]) == 2
    assert main(["new", "--secret-env", "MISSING_ENV_VAR_HLID"]) == 1
    _ = capsys.readouterr()

    # inspect --json (verified true)
    rc = main(["inspect", created, "--secret-env", "HLID_TEST_SECRET", "--context", "cli", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["hlid"] == created
    assert payload["user_data"] == "ab"
    assert payload["verified"] is True

    # inspect plain text
    rc = main(["inspect", created])
    assert rc == 0
    assert f"hlid: {created}" in capsys.readouterr().out

    # inspect wrong context -> exit 1
    rc = main(["inspect", created, "--secret-env", "HLID_TEST_SECRET", "--context", "wrong", "--json"])
    assert rc == 1
    assert json.loads(capsys.readouterr().out)["verified"] is False

    # inspect invalid HLID -> exit 1
    assert main(["inspect", "bad-value"]) == 1
    _ = capsys.readouterr()

    # verify valid, wrong context, invalid HLID, missing env var
    assert main(["verify", created, "--secret-env", "HLID_TEST_SECRET", "--context", "cli"]) == 0
    assert capsys.readouterr().out.strip() == "valid"

    assert main(["verify", created, "--secret-env", "HLID_TEST_SECRET", "--context", "wrong"]) == 1
    assert capsys.readouterr().out.strip() == "invalid"

    assert main(["verify", "bad-value", "--secret-env", "HLID_TEST_SECRET"]) == 1
    assert main(["verify", created, "--secret-env", "MISSING_ENV_VAR_HLID"]) == 1
    _ = capsys.readouterr()
