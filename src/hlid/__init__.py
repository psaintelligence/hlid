import hashlib
import hmac
import re
import secrets
from datetime import datetime as dt_datetime
from datetime import timezone

__version__ = "0.2.4"
__all__ = ["HLID", "hlid", "__version__"]

_HLID_PATTERN = re.compile(r"[0-9]{8}-[0-9]{4}-[0-9]{4}-[0-9]{2}[0-9a-f]{2}-[0-9a-f]{12}")
_USER_DATA_HEX_PATTERN = re.compile(r"[0-9a-f]{2}")
_MIN_SECRET_LENGTH = 16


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


def _validate_secret(secret: str) -> None:
    """Validate that an HMAC signing secret is non-whitespace and at least 16 characters."""
    if not secret.strip() or len(secret) < _MIN_SECRET_LENGTH:
        raise ValueError("HLID secret too short; must be 16 chars or longer.")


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


def _trunc_sha256_hmac_else_nonce(value: str, secret: str | None = None) -> str:
    """Generate a 12-hex-char CSPRNG nonce or truncated SHA-256 HMAC suffix."""
    if secret is None:
        return secrets.token_hex(6)  # 6 bytes = 12 lowercase hex chars

    # First 12 lowercase hex chars of HMAC-SHA256
    return hmac.new(secret.encode(), msg=value.encode(), digestmod=hashlib.sha256).hexdigest()[:12]


class HLID:
    """
    A human-readable twist on ULID/UUID values; A unique human-time-lexicographically sortable
    identifier using the same form as a UUID4 which makes it possible to use with existing UUID4
    systems such as database storage and validators.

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

    _value: str
    _is_signed: bool

    def __init__(self, value: str | None = None, secret: str | None = None, user_data: str = "00") -> None:
        _validate_user_data(user_data)
        if secret is not None:
            _validate_secret(secret)

        self._is_signed = False

        if value is not None:
            if value != value.lower():
                raise ValueError("HLID invalid, be lowercase hex chars only.")
            if len(value) == 32 and "-" not in value:
                value = f"{value[0:8]}-{value[8:12]}-{value[12:16]}-{value[16:20]}-{value[20:32]}"
            if not _HLID_PATTERN.fullmatch(value):
                raise ValueError("HLID invalid value.")
            self._value = value
        else:
            ts = dt_datetime.now(timezone.utc)
            hlid_ts = _format_timestamp(ts, user_data)
            hlid_ts_suffix = _trunc_sha256_hmac_else_nonce(value=hlid_ts, secret=secret)
            self._value = f"{hlid_ts}-{hlid_ts_suffix}"

        if secret is not None:
            self._is_signed = True
            hlid_ts, hlid_sign = self._value.rsplit("-", 1)
            expected_hmac = _trunc_sha256_hmac_else_nonce(value=hlid_ts, secret=secret)
            if not hmac.compare_digest(hlid_sign, expected_hmac):
                raise ValueError("HLID fails HMAC check.")

        try:
            _ = self.datetime  # validate calendar date & time components
        except ValueError as err:
            raise ValueError("HLID invalid value.") from err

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
            return False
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
    def hex(self) -> str:
        """
        Return the HLID as a string with the "-" removed.

        :return: 32-character lowercase hex string
        """
        return self._value.replace("-", "")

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
        subsecond_value = int(subsecond_str)

        if subsecond_value > 9999:
            raise ValueError(f"HLID subsecond value out of range: {subsecond_value} (max 9999)")

        return dt_datetime(
            year=int(self._value[0:4]),
            month=int(self._value[4:6]),
            day=int(self._value[6:8]),
            hour=int(self._value[9:11]),
            minute=int(self._value[11:13]),
            second=int(self._value[14:16]),
            microsecond=subsecond_value * 100,
            tzinfo=timezone.utc,
        )

    @classmethod
    def from_datetime(cls, dt: dt_datetime, user_data: str = "00", secret: str | None = None) -> "HLID":
        """
        Create an HLID from a specific datetime object.

        This allows generating HLIDs with a specific timestamp instead of the current time.
        Useful for backdating identifiers or creating test data.

        :param dt: datetime object (will be converted to UTC if it has timezone info)
        :param user_data: Two-character lowercase hex string for user data (default "00")
        :param secret: Optional secret for HMAC signing (must be 16+ characters)
        :return: New HLID instance with the specified datetime
        :raises ValueError: If datetime has no timezone info, user_data is invalid, or secret is too short
        """
        if dt.tzinfo is None:
            raise ValueError("datetime must have timezone information (use timezone.utc or other tzinfo)")

        _validate_user_data(user_data)
        if secret is not None:
            _validate_secret(secret)

        dt_utc = dt.astimezone(timezone.utc)
        hlid_ts = _format_timestamp(dt_utc, user_data)
        hlid_ts_suffix = _trunc_sha256_hmac_else_nonce(value=hlid_ts, secret=secret)
        hlid_value = f"{hlid_ts}-{hlid_ts_suffix}"

        return cls(value=hlid_value, secret=secret)


def hlid(secret: str | None = None, user_data: str = "00") -> HLID:
    """Create and return a new HLID instance."""
    return HLID(secret=secret, user_data=user_data)
