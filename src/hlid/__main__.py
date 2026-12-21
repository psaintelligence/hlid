"""Minimal command-line interface for generating, inspecting, and verifying HLIDs."""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from hlid import HLID, HLIDGenerator, __version__


def _parse_iso_datetime(raw: str) -> datetime:
    """Parse an ISO-8601 datetime string (handling trailing 'Z' on Python 3.10)."""
    normalized = f"{raw[:-1]}+00:00" if raw.endswith(("Z", "z")) else raw
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _read_secret_env(var_name: str) -> str:
    """Read an HMAC secret from an environment variable (never passed on argv)."""
    value = os.environ.get(var_name)
    if value is None:
        raise ValueError(f"Environment variable '{var_name}' is not set.")
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hlid", description="Generate, inspect, and verify HLID values.")
    parser.add_argument("--version", action="version", version=f"hlid {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    new_parser = subparsers.add_parser("new", help="Generate one or more HLIDs.")
    new_parser.add_argument("--user-data", dest="user_data", default=None, help="2-char lowercase hex user-data byte.")
    new_parser.add_argument(
        "--secret-env",
        dest="secret_env",
        default=None,
        help="Name of environment variable holding the HMAC signing secret.",
    )
    new_parser.add_argument("--context", default="", help="Optional HMAC domain-separation context.")
    new_parser.add_argument("--count", type=int, default=1, help="Number of HLIDs to generate (default: 1).")
    new_parser.add_argument(
        "--monotonic",
        action="store_true",
        help="Use thread-safe monotonic generation (strict ordering within the same tick).",
    )
    new_parser.add_argument("--hex", action="store_true", help="Output compact 32-char hex without hyphens.")
    new_parser.add_argument(
        "--datetime",
        dest="dt",
        default=None,
        help="ISO-8601 timestamp (naive values assumed UTC); incompatible with --monotonic.",
    )

    inspect_parser = subparsers.add_parser("inspect", help="Parse and display components of an HLID.")
    inspect_parser.add_argument("value", help="HLID string (hyphenated or 32-char compact hex).")
    inspect_parser.add_argument(
        "--secret-env",
        dest="secret_env",
        default=None,
        help="Optional environment variable holding the HMAC secret to verify.",
    )
    inspect_parser.add_argument("--context", default="", help="Optional HMAC domain-separation context.")
    inspect_parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    verify_parser = subparsers.add_parser("verify", help="Verify an HLID's HMAC-SHA256 signature.")
    verify_parser.add_argument("value", help="HLID string (hyphenated or 32-char compact hex).")
    verify_parser.add_argument(
        "--secret-env",
        dest="secret_env",
        required=True,
        help="Name of environment variable holding the HMAC signing secret.",
    )
    verify_parser.add_argument("--context", default="", help="Optional HMAC domain-separation context.")

    return parser


def _cmd_new(args: argparse.Namespace) -> int:
    count = int(args.count)
    if count < 1:
        print("Error: --count must be >= 1.", file=sys.stderr)
        return 2

    monotonic = bool(args.monotonic)
    raw_dt: str | None = args.dt
    if monotonic and raw_dt is not None:
        print("Error: --monotonic cannot be combined with --datetime.", file=sys.stderr)
        return 2

    secret_env: str | None = args.secret_env
    user_data: str | None = args.user_data
    context: str = args.context
    as_hex = bool(args.hex)

    try:
        secret = _read_secret_env(secret_env) if secret_env is not None else None
        if raw_dt is not None:
            dt = _parse_iso_datetime(raw_dt)
            ud = "00" if user_data is None else user_data
            items = [HLID.from_datetime(dt, user_data=ud, secret=secret, context=context) for _ in range(count)]
        elif monotonic:
            gen = HLIDGenerator(secret=secret, user_data=user_data, context=context)
            items = [gen.next() for _ in range(count)]
        else:
            items = [HLID(secret=secret, user_data=user_data, context=context) for _ in range(count)]
    except ValueError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    for item in items:
        print(item.hex if as_hex else str(item))
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    value: str = args.value
    secret_env: str | None = args.secret_env
    context: str = args.context
    as_json = bool(args.as_json)

    try:
        identifier = HLID.parse(value)
        secret = _read_secret_env(secret_env) if secret_env is not None else None
        verified: bool | None = identifier.verify(secret, context=context) if secret is not None else None
    except ValueError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    info: dict[str, object] = {
        "hlid": str(identifier),
        "hex": identifier.hex,
        "uuid": str(identifier.to_uuid()),
        "datetime": identifier.datetime.isoformat(),
        "time": identifier.time,
        "age": identifier.age,
        "user_data": identifier.user_data,
    }
    if verified is not None:
        info["verified"] = verified

    if as_json:
        print(json.dumps(info, indent=2))
    else:
        for key, val in info.items():
            print(f"{key}: {val}")

    return 0 if verified is not False else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    value: str = args.value
    secret_env: str = args.secret_env
    context: str = args.context

    try:
        identifier = HLID.parse(value)
        secret = _read_secret_env(secret_env)
        ok = identifier.verify(secret, context=context)
    except ValueError as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1

    print("valid" if ok else "invalid")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for ``hlid``."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    command: str = args.command
    if command == "new":
        return _cmd_new(args)
    if command == "inspect":
        return _cmd_inspect(args)
    return _cmd_verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
