import copy
import hmac
import pickle
import secrets
from datetime import datetime, timedelta, timezone, tzinfo
from unittest.mock import ANY, patch

import pytest

import hlid as hlid_module
from hlid import HLID, __version__, hlid

VALID_HLID = "20250101-1234-5678-00ff-1234567890ab"


def test_public_exports() -> None:
    """Verify __all__ exposes the public API."""
    assert hlid_module.__all__ == ["HLID", "HLIDGenerator", "hlid", "hlid_monotonic", "__version__"]
    assert isinstance(__version__, str)


def test_hmac_compare_digest_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure HMAC verification uses timing-safe hmac.compare_digest and generation skips redundant checks."""
    calls: list[tuple[str, str]] = []
    real_compare = hmac.compare_digest

    def spy_compare(a: str, b: str) -> bool:
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy_compare)

    secret = secrets.token_hex(16)
    signed = HLID(secret=secret)
    assert len(calls) == 0

    verified = HLID(str(signed), secret=secret)
    assert verified == signed
    assert len(calls) == 1

    with pytest.raises(ValueError, match="HLID fails HMAC check"):
        _ = HLID(str(signed), secret=secrets.token_hex(16))
    assert len(calls) == 2


def test_from_datetime_computes_hmac_once() -> None:
    """HLID.from_datetime must compute the HMAC once without redundant re-verification."""
    secret = secrets.token_hex(16)
    dt = datetime(2025, 6, 15, 10, 20, 30, 450000, tzinfo=timezone.utc)
    with (
        patch.object(hmac, "new", wraps=hmac.new) as spy_new,
        patch.object(hmac, "compare_digest", wraps=hmac.compare_digest) as spy_compare,
    ):
        signed = HLID.from_datetime(dt, user_data="ab", secret=secret)
    assert spy_new.call_count == 1
    assert spy_compare.call_count == 0
    assert repr(signed) == f"HLID({signed})s"
    assert HLID(str(signed), secret=secret) == signed


def test_hmac_rejects_tampered_components() -> None:
    """Tampering with timestamp, user_data, or suffix must fail HMAC verification."""
    secret = secrets.token_hex(16)
    dt = datetime(2025, 6, 15, 10, 20, 30, 450000, tzinfo=timezone.utc)
    signed = HLID.from_datetime(dt, user_data="ab", secret=secret)
    raw = str(signed)

    # Tamper with year
    tampered_ts = "2026" + raw[4:]
    with pytest.raises(ValueError, match="HLID fails HMAC check"):
        _ = HLID(tampered_ts, secret=secret)

    # Tamper with user_data
    tampered_ud = raw[:21] + "cd" + raw[23:]
    with pytest.raises(ValueError, match="HLID fails HMAC check"):
        _ = HLID(tampered_ud, secret=secret)

    # Tamper with HMAC suffix
    last_char = "0" if raw[-1] != "0" else "1"
    tampered_sig = raw[:-1] + last_char
    with pytest.raises(ValueError, match="HLID fails HMAC check"):
        _ = HLID(tampered_sig, secret=secret)


@pytest.mark.parametrize(
    "bad_value",
    [
        "",  # empty string
        VALID_HLID + "x",  # trailing junk
        VALID_HLID + "0000",  # extra digits
        VALID_HLID + "\n",  # trailing newline
        VALID_HLID[:-1],  # truncated by 1
        VALID_HLID[:23],  # missing suffix
        "202501011-234-5678-00ff-1234567890ab",  # shifted first hyphen
        "20250101-12345-678-00ff-1234567890ab",  # shifted second hyphen
        "20250101-1234-56780-0ff-1234567890ab",  # shifted third hyphen
        "20250101-1234-5678-00ff1-234567890ab",  # shifted fourth hyphen
        "20250101-1234-5678-00ff1234567890ab",  # missing fourth hyphen (35 chars)
        "20250101-1234-5678-00zz-1234567890ab",  # non-hex user_data
        "20250101-1234-5678-00ff-1234567890gz",  # non-hex suffix
        "+0250101-1234-5678-00ff-1234567890ab",  # leading plus sign
        "-0250101-1234-5678-00ff-1234567890ab",  # leading minus sign
        " 0250101-1234-5678-00ff-1234567890ab",  # leading whitespace
        "20250101- 234-5678-00ff-1234567890ab",  # embedded whitespace
        "20250101-+234-5678-00ff-1234567890ab",  # embedded plus sign
        "٢٠٢٥٠١٠١-1234-5678-00ff-1234567890ab",  # non-ASCII Unicode digits
        "20250101-1234-5678-00ff-12345678",  # 32 chars WITH hyphens (not valid hex)
        "A" * 100_000,  # oversized malformed string
        "00000101-0000-0000-0000-1234567890ab",  # year 0000
        "19000229-1200-0000-0000-1234567890ab",  # non-leap century Feb 29
        "20250431-1200-0000-0000-1234567890ab",  # invalid April 31
        "20250001-1200-0000-0000-1234567890ab",  # month 00
        "20250100-1200-0000-0000-1234567890ab",  # day 00
        "20250101-1260-0000-0000-1234567890ab",  # minute 60
    ],
)
def test_strict_hlid_format_validation(bad_value: str) -> None:
    """Malformed HLID strings must fail strict regex validation."""
    with pytest.raises(ValueError, match="HLID invalid value"):
        _ = HLID(bad_value)


def test_century_leap_year_2000_valid() -> None:
    """2000-02-29 is a valid leap day."""
    h = HLID("20000229-1200-0000-0000-1234567890ab")
    assert h.datetime == datetime(2000, 2, 29, 12, 0, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("bad_user_data", ["+1", "-1", " 1", "1 ", "1\n", "0g", "z0"])
def test_strict_user_data_validation(bad_user_data: str) -> None:
    """Signs, spaces, and non-hex characters in user_data must be rejected."""
    with pytest.raises(ValueError, match="must contain only hex characters"):
        _ = HLID(user_data=bad_user_data)

    dt = datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="must contain only hex characters"):
        _ = HLID.from_datetime(dt, user_data=bad_user_data)


@pytest.mark.parametrize(
    "bad_secret",
    [
        "",
        "   ",
        " " * 20,
        "\t\n" * 10,
        "short-secret-15",
        "a" + " " * 15,
        "   short123   ",
        "\t" * 10 + "abcdef",
    ],
)
def test_empty_whitespace_and_short_secret_rejected(bad_secret: str) -> None:
    """Empty, whitespace-only, or <16 char secrets must raise ValueError everywhere."""
    with pytest.raises(ValueError, match="HLID secret too short"):
        _ = HLID(secret=bad_secret)

    with pytest.raises(ValueError, match="HLID secret too short"):
        _ = HLID(VALID_HLID, secret=bad_secret)

    with pytest.raises(ValueError, match="HLID secret too short"):
        _ = hlid(secret=bad_secret)

    dt = datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="HLID secret too short"):
        _ = HLID.from_datetime(dt, secret=bad_secret)


@pytest.mark.parametrize("year", [1, 42, 476, 999])
def test_from_datetime_year_under_1000(year: int) -> None:
    """Years < 1000 must zero-pad to 4 digits and round-trip cleanly."""
    dt = datetime(year, 3, 5, 7, 8, 9, 123400, tzinfo=timezone.utc)
    h = HLID.from_datetime(dt, user_data="fe")
    assert str(h).startswith(f"{year:04d}0305-0708-0912-34fe-")
    assert len(str(h)) == 36
    assert h.datetime == dt
    assert h.user_data == "fe"
    assert HLID(str(h)) == h


def test_repr_signed_and_unsigned() -> None:
    """repr() distinguishes signed ('s' suffix) and unsigned HLIDs."""
    secret = secrets.token_hex(16)
    unsigned = HLID()
    assert repr(unsigned) == f"HLID({unsigned})"

    signed = HLID(secret=secret)
    assert repr(signed) == f"HLID({signed})s"

    reconstructed_signed = HLID(str(signed), secret=secret)
    assert repr(reconstructed_signed) == f"HLID({signed})s"

    reconstructed_unsigned = HLID(str(signed))
    assert repr(reconstructed_unsigned) == f"HLID({signed})"

    dt = datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    from_dt_signed = HLID.from_datetime(dt, secret=secret)
    assert repr(from_dt_signed) == f"HLID({from_dt_signed})s"


def test_call_returns_string_value() -> None:
    """Calling an HLID instance returns its formatted string value."""
    h = HLID()
    assert h() == str(h)
    assert isinstance(h(), str)


def test_hlid_helper_with_user_data_and_secret() -> None:
    """hlid() helper supports optional secret and user_data arguments."""
    h_ud = hlid(user_data="cafe"[:2])
    assert h_ud.user_data == "ca"

    secret = secrets.token_hex(16)
    h_both = hlid(secret=secret, user_data="ef")
    assert h_both.user_data == "ef"
    assert repr(h_both) == f"HLID({h_both})s"
    assert HLID(h_both.hex, secret=secret) == h_both


def test_reflected_equality_with_any() -> None:
    """Returning NotImplemented from __eq__ enables reflected equality (e.g., unittest.mock.ANY)."""
    h = HLID()
    assert h == ANY
    assert ANY == h  # noqa: SIM300


def test_slots_prevent_arbitrary_attributes() -> None:
    """HLID instances use __slots__ to reduce memory and disallow dynamic attributes."""
    h = HLID()
    attr = "extra"
    with pytest.raises(AttributeError):
        setattr(h, attr, 1)


def test_pickle_and_copy_roundtrip() -> None:
    """pickle (all protocols) and copy/deepcopy preserve value and _is_signed state."""
    secret = secrets.token_hex(16)
    for instance in (HLID(user_data="0a"), HLID(secret=secret, user_data="0b")):
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            restored = pickle.loads(pickle.dumps(instance, protocol=proto))
            assert restored == instance
            assert str(restored) == str(instance)
            assert repr(restored) == repr(instance)
        for copied in (copy.copy(instance), copy.deepcopy(instance)):
            assert copied == instance
            assert str(copied) == str(instance)
            assert repr(copied) == repr(instance)


class _NaiveTzInfo(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return None


def test_from_datetime_rejects_custom_naive_tzinfo() -> None:
    """tzinfo subclasses returning utcoffset() == None are naive and must be rejected."""
    dt = datetime(2025, 1, 1, 12, 0, 0, tzinfo=_NaiveTzInfo())
    with pytest.raises(ValueError, match="timezone information"):
        _ = HLID.from_datetime(dt)


@pytest.mark.parametrize(
    ("input_us", "expected_us"),
    [
        (0, 0),
        (99, 0),
        (123499, 123400),
        (999999, 999900),
    ],
)
def test_from_datetime_microsecond_truncation(input_us: int, expected_us: int) -> None:
    """Sub-100us precision is truncated to 10^-4 second units."""
    dt = datetime(2025, 5, 1, 12, 0, 0, input_us, tzinfo=timezone.utc)
    assert HLID.from_datetime(dt).datetime.microsecond == expected_us


def test_from_datetime_utc_rollover() -> None:
    """Positive and negative UTC offsets crossing midnight/year boundaries convert accurately."""
    dt_neg = datetime(2024, 12, 31, 22, 30, 0, tzinfo=timezone(timedelta(hours=-5)))
    assert HLID.from_datetime(dt_neg).datetime == datetime(2025, 1, 1, 3, 30, 0, tzinfo=timezone.utc)

    dt_pos = datetime(2025, 1, 1, 1, 15, 0, tzinfo=timezone(timedelta(hours=5)))
    assert HLID.from_datetime(dt_pos).datetime == datetime(2024, 12, 31, 20, 15, 0, tzinfo=timezone.utc)


def test_signed_determinism_vs_unsigned_randomness() -> None:
    """Signed HLIDs are deterministic per (timestamp, user_data, secret); unsigned use CSPRNG."""
    dt = datetime(2025, 6, 15, 10, 20, 30, 450000, tzinfo=timezone.utc)
    secret = secrets.token_hex(16)
    s1 = HLID.from_datetime(dt, user_data="ab", secret=secret)
    s2 = HLID.from_datetime(dt, user_data="ab", secret=secret)
    assert s1 == s2

    u1 = HLID.from_datetime(dt, user_data="ab")
    u2 = HLID.from_datetime(dt, user_data="ab")
    assert u1 != u2


def test_future_hlid_has_negative_age() -> None:
    """HLIDs timestamped in the future report a negative age in seconds."""
    future = datetime.now(timezone.utc) + timedelta(hours=1)
    h = HLID.from_datetime(future)
    assert h.age < 0


def test_32_char_hex_edge_cases() -> None:
    """32-char compact hex parsing must enforce case, calendar, and HMAC validation."""
    secret = secrets.token_hex(16)
    signed = HLID(secret=secret, user_data="cd")
    hex_str = signed.hex
    assert len(hex_str) == 32

    with pytest.raises(ValueError, match="lowercase hex chars only"):
        _ = HLID(hex_str.upper())

    verified = HLID(hex_str, secret=secret)
    assert verified == signed
    assert repr(verified) == f"HLID({signed})s"

    with pytest.raises(ValueError, match="HLID fails HMAC check"):
        _ = HLID(hex_str, secret=secrets.token_hex(16))

    with pytest.raises(ValueError, match="HLID invalid value"):
        _ = HLID("202502291200000000001234567890ab")
