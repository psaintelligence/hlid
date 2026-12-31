import builtins
import hashlib
import hmac
import re
import secrets
import threading
import uuid
from datetime import datetime as dt_datetime
from datetime import timedelta, timezone

__version__ = "0.3.2"
__all__ = ["HLID", "HLIDGenerator", "hlid", "hlid_monotonic", "__version__"]

_HLID_PATTERN = re.compile(r"[0-9]{8}-[0-9]{4}-[0-9]{4}-[0-9]{2}[0-9a-f]{2}-[0-9a-f]{12}")
_USER_DATA_HEX_PATTERN = re.compile(r"[0-9a-f]{2}")
_MIN_SECRET_LENGTH = 16
_MAX_NONCE_48 = 1 << 48
_MAX_INT_128 = 1 << 128


def _validate_user_data(user_data: str) -> None:
    """Validate that user_data is a 2-character lowercase hexadecimal string."""
    if not user_data:
        raise ValueError("HLID user-data cannot be empty.")
    if len(user_data) != 2:
        raise ValueError(f"HLID user-data must be exactly 2 characters, got {len(user_data)}.")
    if user_data != user_data.lower():
        raise ValueError(f"HLID user-data must be lowercase, got '{user_data}'.")
    if not _USER_DATA_HEX_PATTERN.fullmatch(user_data):
        raise ValueError(f"HLID user-data must contain only hex characters, got '{user_data}'.")


def _normalize_secret(secret: str | bytes) -> bytes:
    """Validate and encode an HMAC signing secret (str or bytes, min length 16)."""
    if isinstance(secret, bytes):
        if len(secret) < _MIN_SECRET_LENGTH:
            raise ValueError("HLID secret too short; must be 16 bytes or longer.")
        return secret
    if len(secret.strip()) < _MIN_SECRET_LENGTH:
        raise ValueError("HLID secret too short; must be 16 chars or longer.")
    return secret.encode("utf-8")


def _normalize_context(context: str | bytes) -> bytes:
    """Encode an optional HMAC domain-separation context to bytes."""
    if isinstance(context, bytes):
        return context
    return context.encode("utf-8")


def _format_timestamp(dt_utc: dt_datetime, user_data: str) -> str:
    """Format a UTC datetime and validated user_data into the HLID prefix."""
    subsecond_value = dt_utc.microsecond // 100
    subsecond_str = f"{subsecond_value:04d}"
    return (
        f"{dt_utc.year:04d}{dt_utc.month:02d}{dt_utc.day:02d}-"
        f"{dt_utc.hour:02d}{dt_utc.minute:02d}-"
        f"{dt_utc.second:02d}{subsecond_str[:2]}-"
        f"{subsecond_str[2:]}{user_data}"
    )


def _trunc_sha256_hmac_else_nonce(value: str, secret: bytes | None = None, context: bytes = b"") -> str:
    """Generate a 12-hex-char CSPRNG nonce or truncated SHA-256 HMAC suffix."""
    if secret is None:
        return secrets.token_hex(6)  # 6 bytes = 12 lowercase hex chars

    msg = value.encode("ascii") if not context else value.encode("ascii") + b"\x00" + context
    return hmac.new(secret, msg=msg, digestmod=hashlib.sha256).hexdigest()[:12]


class HLID:
    """
    A human-readable twist on ULID/UUID values; a unique human-time-lexicographically sortable
    identifier using the standard UUID 8-4-4-4-12 (128-bit hex) layout compatible with generic
    UUID database columns and parsers (such as PostgreSQL ``uuid`` and Python ``uuid.UUID``).
    Because the version and variant nibbles carry timestamp digits, strict RFC 4122/9562
    UUIDv4-only validators will reject HLIDs.

        20241105-1108-5200-00ff-8fa646f09a7e
        ^        ^    ^ ^  ^ ^  ^
        |        |    | |  | |  |- 12x hex: nonce-value -or- hmac-value
        |        |    | |  | |- 2x hex: one byte of user-data; 2x hex chars
        |        |    | |+ |- 4x digits: 10^-4 seconds; tenth of millisecond
        |        |    |- 2x digits: seconds
        |        |- 4x digits: hours and minutes
        |- 8x digits: year and month and day

    HLID example value:     20241105-0153-0041-0874-67961ce919d7
    UUID4 comparison value: 1c21583a-9b17-11ef-99e9-d34117a8d86d
    """

    __slots__ = ("_value", "_is_signed")

    _value: str
    _is_signed: bool

    def __init__(
        self,
        value: str | None = None,
        secret: str | builtins.bytes | None = None,
        user_data: str | None = None,
        *,
        context: str | builtins.bytes = b"",
    ) -> None:
        if value is not None:
            if user_data is not None:
                raise ValueError("Cannot specify user_data when parsing an existing HLID value.")
            secret_bytes = _normalize_secret(secret) if secret is not None else None
            context_bytes = _normalize_context(context)

            if len(value) not in (32, 36):
                raise ValueError("HLID invalid value.")
            if value != value.lower():
                raise ValueError("HLID invalid, be lowercase hex chars only.")
            if len(value) == 32 and "-" not in value:
                value = f"{value[0:8]}-{value[8:12]}-{value[12:16]}-{value[16:20]}-{value[20:32]}"
            if not _HLID_PATTERN.fullmatch(value):
                raise ValueError("HLID invalid value.")
            self._value = value
            self._is_signed = False

            try:
                _ = self.datetime  # validate calendar date & time components before HMAC
            except ValueError as err:
                raise ValueError("HLID invalid value.") from err

            if secret_bytes is not None:
                hlid_ts, hlid_sign = self._value.rsplit("-", 1)
                expected_hmac = _trunc_sha256_hmac_else_nonce(value=hlid_ts, secret=secret_bytes, context=context_bytes)
                if not hmac.compare_digest(hlid_sign, expected_hmac):
                    raise ValueError("HLID fails HMAC check.")
                self._is_signed = True
        else:
            effective_user_data = "00" if user_data is None else user_data
            _validate_user_data(effective_user_data)
            secret_bytes = _normalize_secret(secret) if secret is not None else None
            context_bytes = _normalize_context(context)

            ts = dt_datetime.now(timezone.utc)
            hlid_ts = _format_timestamp(ts, effective_user_data)
            hlid_ts_suffix = _trunc_sha256_hmac_else_nonce(value=hlid_ts, secret=secret_bytes, context=context_bytes)
            self._value = f"{hlid_ts}-{hlid_ts_suffix}"
            self._is_signed = secret_bytes is not None

    @classmethod
    def _from_parts(cls, value: str, *, is_signed: bool) -> "HLID":
        """Construct an HLID instance from an already-validated canonical value."""
        instance = cls.__new__(cls)
        instance._value = value
        instance._is_signed = is_signed
        return instance

    def __getstate__(self) -> tuple[str, bool]:
        return (self._value, self._is_signed)

    def __setstate__(self, state: tuple[str, bool]) -> None:
        self._value, self._is_signed = state

    def __call__(self) -> str:
        return self._value

    def __repr__(self) -> str:
        if self._is_signed:
            return f"HLID({self._value})s"
        return f"HLID({self._value})"

    def __str__(self) -> str:
        return self._value

    def __eq__(self, other: object) -> bool:
        """
        Compare two HLID instances for equality based on their string values.

        :param other: Another object to compare with
        :return: True if both HLIDs have the same value, False otherwise
        """
        if not isinstance(other, HLID):
            return NotImplemented
        return self._value == other._value

    def __hash__(self) -> int:
        """
        Return hash of the HLID value to allow use in sets and as dict keys.

        :return: Hash of the HLID string value
        """
        return hash(self._value)

    def __lt__(self, other: object) -> bool:
        """
        Less than comparison for lexicographic sorting.

        :param other: Another HLID instance to compare with
        :return: True if this HLID is less than the other
        :raises TypeError: If other is not an HLID instance
        """
        if not isinstance(other, HLID):
            return NotImplemented
        return self._value < other._value

    def __le__(self, other: object) -> bool:
        """
        Less than or equal comparison for lexicographic sorting.

        :param other: Another HLID instance to compare with
        :return: True if this HLID is less than or equal to the other
        :raises TypeError: If other is not an HLID instance
        """
        if not isinstance(other, HLID):
            return NotImplemented
        return self._value <= other._value

    def __gt__(self, other: object) -> bool:
        """
        Greater than comparison for lexicographic sorting.

        :param other: Another HLID instance to compare with
        :return: True if this HLID is greater than the other
        :raises TypeError: If other is not an HLID instance
        """
        if not isinstance(other, HLID):
            return NotImplemented
        return self._value > other._value

    def __ge__(self, other: object) -> bool:
        """
        Greater than or equal comparison for lexicographic sorting.

        :param other: Another HLID instance to compare with
        :return: True if this HLID is greater than or equal to the other
        :raises TypeError: If other is not an HLID instance
        """
        if not isinstance(other, HLID):
            return NotImplemented
        return self._value >= other._value

    @property
    def is_signed(self) -> bool:
        """Return True if this HLID was generated or verified with an HMAC secret."""
        return self._is_signed

    @property
    def hex(self) -> str:
        """
        Return the HLID as a string with the "-" removed.

        :return: 32-character lowercase hex string
        """
        return self._value.replace("-", "")

    @property
    def bytes(self) -> builtins.bytes:
        """Return the 16-byte raw binary representation of the HLID."""
        return builtins.bytes.fromhex(self.hex)

    @property
    def int(self) -> builtins.int:
        """Return the 128-bit unsigned integer representation of the HLID."""
        return builtins.int(self.hex, 16)

    def to_uuid(self) -> uuid.UUID:
        """Return the HLID represented as a standard ``uuid.UUID`` object."""
        return uuid.UUID(self._value)

    def verify(self, secret: str | builtins.bytes, *, context: str | builtins.bytes = b"") -> bool:
        """
        Verify this HLID's HMAC-SHA256 suffix using timing-safe comparison.

        Does not mutate ``is_signed``.

        :param secret: Signing secret (at least 16 non-whitespace chars or 16 bytes)
        :param context: Optional domain-separation context used when signing
        :return: True if the HMAC matches, False otherwise
        """
        secret_bytes = _normalize_secret(secret)
        context_bytes = _normalize_context(context)
        hlid_ts, hlid_sign = self._value.rsplit("-", 1)
        expected_hmac = _trunc_sha256_hmac_else_nonce(value=hlid_ts, secret=secret_bytes, context=context_bytes)
        return hmac.compare_digest(hlid_sign, expected_hmac)

    @property
    def user_data(self) -> str:
        """
        Extract and return the user-data byte from the HLID.

        The user-data is stored at positions 21-23 in the formatted HLID string
        (2 hex characters representing one byte).

        :return: Two-character hex string representing the user-data byte
        """
        return self._value[21:23]

    @property
    def age(self) -> float:
        """
        Return the age in seconds of the HLID value.

        :return: float
        """
        return (dt_datetime.now(timezone.utc) - self.datetime).total_seconds()

    @property
    def time(self) -> float:
        """
        Return the time-since-epoch time value of the HLID value.

        :return: float
        """
        return self.datetime.timestamp()

    @property
    def datetime(self) -> dt_datetime:
        """
        Return the datetime that the HLID value represents.

        The HLID format encodes time with 10^-4 second resolution (tenths of milliseconds).
        This is converted to microseconds by multiplying by 100:
        - HLID subsecond value range: 0000-9999 (represents 0.0000s to 0.9999s)
        - Microsecond range: 0-999900 (0.9999s * 1000000 us/s = 999900 us)

        :return: datetime object in UTC timezone
        """
        subsecond_str = self._value[16:18] + self._value[19:21]
        subsecond_value = builtins.int(subsecond_str)

        return dt_datetime(
            year=builtins.int(self._value[0:4]),
            month=builtins.int(self._value[4:6]),
            day=builtins.int(self._value[6:8]),
            hour=builtins.int(self._value[9:11]),
            minute=builtins.int(self._value[11:13]),
            second=builtins.int(self._value[14:16]),
            microsecond=subsecond_value * 100,
            tzinfo=timezone.utc,
        )

    @classmethod
    def parse(
        cls,
        value: str,
        secret: str | builtins.bytes | None = None,
        *,
        context: str | builtins.bytes = b"",
    ) -> "HLID":
        """Parse and validate an existing HLID string (hyphenated or 32-char compact hex)."""
        return cls(value=value, secret=secret, context=context)

    @classmethod
    def is_valid(
        cls,
        value: str,
        secret: str | builtins.bytes | None = None,
        *,
        context: str | builtins.bytes = b"",
    ) -> bool:
        """
        Return True if ``value`` is a valid HLID (and matches ``secret``/``context`` if given).

        Raises ``ValueError`` if ``secret`` itself is invalid (e.g. shorter than 16 chars/bytes)
        so misconfigured callers fail loudly.
        """
        if secret is not None:
            _ = _normalize_secret(secret)
        try:
            _ = cls(value=value, secret=secret, context=context)
        except ValueError:
            return False
        return True

    @classmethod
    def from_uuid(
        cls,
        value: uuid.UUID,
        secret: str | builtins.bytes | None = None,
        *,
        context: str | builtins.bytes = b"",
    ) -> "HLID":
        """Construct and validate an HLID from a ``uuid.UUID`` object."""
        return cls(value=str(value), secret=secret, context=context)

    @classmethod
    def from_bytes(
        cls,
        data: builtins.bytes,
        secret: str | builtins.bytes | None = None,
        *,
        context: str | builtins.bytes = b"",
    ) -> "HLID":
        """Construct and validate an HLID from exactly 16 raw bytes."""
        if len(data) != 16:
            raise ValueError(f"HLID bytes must be exactly 16 bytes, got {len(data)}.")
        return cls(value=data.hex(), secret=secret, context=context)

    @classmethod
    def from_int(
        cls,
        value: builtins.int,
        secret: str | builtins.bytes | None = None,
        *,
        context: str | builtins.bytes = b"",
    ) -> "HLID":
        """Construct and validate an HLID from a 128-bit unsigned integer."""
        if isinstance(value, bool) or value < 0 or value >= _MAX_INT_128:
            raise ValueError("HLID integer must be between 0 and 2^128 - 1.")
        return cls(value=f"{value:032x}", secret=secret, context=context)

    @classmethod
    def from_datetime(
        cls,
        dt: dt_datetime,
        user_data: str = "00",
        secret: str | builtins.bytes | None = None,
        *,
        context: str | builtins.bytes = b"",
    ) -> "HLID":
        """
        Create an HLID from a specific datetime object.

        This allows generating HLIDs with a specific timestamp instead of the current time.
        Useful for backdating identifiers or creating test data.

        :param dt: datetime object (will be converted to UTC if it has timezone info)
        :param user_data: Two-character lowercase hex string for user data (default "00")
        :param secret: Optional secret for HMAC signing (min 16 non-whitespace chars or 16 bytes)
        :param context: Optional domain-separation context for HMAC signing
        :return: New HLID instance with the specified datetime
        :raises ValueError: If datetime has no timezone info, user_data is invalid, or secret is too short
        """
        if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
            raise ValueError("datetime must have timezone information (use timezone.utc or other tzinfo)")

        _validate_user_data(user_data)
        secret_bytes = _normalize_secret(secret) if secret is not None else None
        context_bytes = _normalize_context(context)

        dt_utc = dt.astimezone(timezone.utc)
        hlid_ts = _format_timestamp(dt_utc, user_data)
        hlid_ts_suffix = _trunc_sha256_hmac_else_nonce(value=hlid_ts, secret=secret_bytes, context=context_bytes)
        return cls._from_parts(f"{hlid_ts}-{hlid_ts_suffix}", is_signed=secret_bytes is not None)


class HLIDGenerator:
    """
    Thread-safe monotonic HLID generator guaranteeing strict lexicographic ordering.

    - **Unsigned mode** (``secret=None``): initializes the 48-bit suffix with a CSPRNG value
      per 100µs tick and increments it for subsequent IDs within the same tick, advancing the
      timestamp by 100µs if the 48-bit suffix overflows.
    - **Signed sequence mode** (``secret`` set, ``user_data=None``): allocates ``user_data``
      across ``sequence_start..sequence_end`` (default ``0..255``) per 100µs tick so rapid
      signed IDs stay unique and strictly ordered without deterministic same-tick collisions.
      Assign disjoint ranges to multiple workers to shard without coordination.
    - **Signed fixed user-data mode** (``secret`` set, ``user_data`` set): preserves the fixed
      ``user_data`` byte and advances the timestamp by 100µs for each same-tick ID.
    """

    __slots__ = (
        "_lock",
        "_secret",
        "_context",
        "_user_data",
        "_sequence_start",
        "_sequence_end",
        "_last_dt",
        "_last_nonce",
        "_last_seq",
    )

    _lock: threading.Lock
    _secret: bytes | None
    _context: bytes
    _user_data: str | None
    _sequence_start: int
    _sequence_end: int
    _last_dt: dt_datetime | None
    _last_nonce: int
    _last_seq: int

    def __init__(
        self,
        secret: str | bytes | None = None,
        user_data: str | None = None,
        *,
        context: str | bytes = b"",
        sequence_start: int = 0,
        sequence_end: int = 255,
    ) -> None:
        if (
            isinstance(sequence_start, bool)
            or isinstance(sequence_end, bool)
            or not (0 <= sequence_start <= sequence_end <= 255)
        ):
            raise ValueError("sequence_start and sequence_end must satisfy 0 <= start <= end <= 255.")
        self._secret = _normalize_secret(secret) if secret is not None else None
        self._context = _normalize_context(context)
        if user_data is not None:
            _validate_user_data(user_data)
        self._user_data = ("00" if user_data is None else user_data) if self._secret is None else user_data
        self._sequence_start = sequence_start
        self._sequence_end = sequence_end
        self._lock = threading.Lock()
        self._last_dt = None
        self._last_nonce = 0
        self._last_seq = sequence_start

    def next(self) -> HLID:
        """Generate and return the next strictly monotonic HLID."""
        with self._lock:
            now = dt_datetime.now(timezone.utc)
            tick_dt = now.replace(microsecond=(now.microsecond // 100) * 100)

            if self._secret is None:
                assert self._user_data is not None
                if self._last_dt is None or tick_dt > self._last_dt:
                    self._last_dt = tick_dt
                    self._last_nonce = secrets.randbits(48)
                else:
                    self._last_nonce += 1
                    if self._last_nonce >= _MAX_NONCE_48:
                        self._last_dt += timedelta(microseconds=100)
                        self._last_nonce = secrets.randbits(48)
                hlid_ts = _format_timestamp(self._last_dt, self._user_data)
                return HLID._from_parts(f"{hlid_ts}-{self._last_nonce:012x}", is_signed=False)  # pyright: ignore[reportPrivateUsage]

            if self._user_data is None:
                if self._last_dt is None or tick_dt > self._last_dt:
                    self._last_dt = tick_dt
                    self._last_seq = self._sequence_start
                else:
                    self._last_seq += 1
                    if self._last_seq > self._sequence_end:
                        self._last_dt += timedelta(microseconds=100)
                        self._last_seq = self._sequence_start
                ud = f"{self._last_seq:02x}"
                hlid_ts = _format_timestamp(self._last_dt, ud)
                sig = _trunc_sha256_hmac_else_nonce(value=hlid_ts, secret=self._secret, context=self._context)
                return HLID._from_parts(f"{hlid_ts}-{sig}", is_signed=True)  # pyright: ignore[reportPrivateUsage]

            if self._last_dt is None or tick_dt > self._last_dt:
                self._last_dt = tick_dt
            else:
                self._last_dt += timedelta(microseconds=100)
            hlid_ts = _format_timestamp(self._last_dt, self._user_data)
            sig = _trunc_sha256_hmac_else_nonce(value=hlid_ts, secret=self._secret, context=self._context)
            return HLID._from_parts(f"{hlid_ts}-{sig}", is_signed=True)  # pyright: ignore[reportPrivateUsage]

    def __call__(self) -> HLID:
        return self.next()


_DEFAULT_MONOTONIC_GENERATOR = HLIDGenerator()


def hlid(secret: str | bytes | None = None, user_data: str = "00", *, context: str | bytes = b"") -> HLID:
    """Create and return a new HLID instance."""
    return HLID(secret=secret, user_data=user_data, context=context)


def hlid_monotonic() -> HLID:
    """Create and return a new strictly monotonic unsigned HLID."""
    return _DEFAULT_MONOTONIC_GENERATOR.next()
