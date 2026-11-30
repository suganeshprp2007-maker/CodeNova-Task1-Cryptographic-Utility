#!/usr/bin/env python3
"""CodeNova Task 1: Cryptographic Hash & Key Derivation Utility.

Educational CLI demonstrating SHA-256/SHA-512, secure salt generation,
PBKDF2-HMAC, HMAC authentication, and file checksum verification.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import secrets
import sys
from pathlib import Path


def hash_text(text: str, algorithm: str = "sha256") -> str:
    """Return the hexadecimal digest of UTF-8 text."""
    return hashlib.new(algorithm, text.encode("utf-8")).hexdigest()


def hash_file(path: str | Path, algorithm: str = "sha256") -> str:
    """Hash a file incrementally so large files need not fit in memory."""
    digest = hashlib.new(algorithm)
    with Path(path).open("rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_salt(length: int = 16) -> str:
    """Generate a cryptographically secure random salt as hexadecimal."""
    if length < 8:
        raise ValueError("Salt length must be at least 8 bytes.")
    return secrets.token_hex(length)


def derive_key(password: str, salt_hex: str, iterations: int = 600_000,
               length: int = 32) -> str:
    """Derive a key using PBKDF2-HMAC-SHA256."""
    if iterations < 1:
        raise ValueError("Iterations must be positive.")
    if length < 1:
        raise ValueError("Key length must be positive.")
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError as exc:
        raise ValueError("Salt must be valid hexadecimal.") from exc
    if not salt:
        raise ValueError("Salt cannot be empty.")
    result = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=length
    )
    return result.hex()


def create_hmac(message: str, secret_key: str,
                algorithm: str = "sha256") -> str:
    """Create an HMAC for a UTF-8 message and shared secret."""
    return hmac.new(
        secret_key.encode("utf-8"),
        message.encode("utf-8"),
        digestmod=algorithm
    ).hexdigest()


def verify_hmac(message: str, secret_key: str, supplied_digest: str,
                algorithm: str = "sha256") -> bool:
    """Verify an HMAC using constant-time comparison."""
    expected = create_hmac(message, secret_key, algorithm)
    return hmac.compare_digest(expected, supplied_digest.strip().lower())


def verify_file_checksum(path: str | Path, expected: str,
                         algorithm: str = "sha256") -> bool:
    """Compare a file's digest with a supplied checksum."""
    actual = hash_file(path, algorithm)
    return hmac.compare_digest(actual.lower(), expected.strip().lower())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="CodeNova Task 1 - Cryptographic Hash & Key Derivation Utility"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("hash-text", help="Hash a text string")
    p.add_argument("text")
    p.add_argument("--algorithm", choices=("sha256", "sha512"), default="sha256")

    p = sub.add_parser("hash-file", help="Hash a file")
    p.add_argument("file")
    p.add_argument("--algorithm", choices=("sha256", "sha512"), default="sha256")

    p = sub.add_parser("salt", help="Generate a secure random salt")
    p.add_argument("--bytes", type=int, default=16, dest="length")

    p = sub.add_parser("derive", help="Derive a key with PBKDF2-HMAC-SHA256")
    p.add_argument("--password", required=True, help="Demo password; avoid real passwords")
    p.add_argument("--salt", help="Hex salt; generated automatically if omitted")
    p.add_argument("--iterations", type=int, default=600_000)
    p.add_argument("--length", type=int, default=32, help="Derived key length in bytes")

    p = sub.add_parser("hmac", help="Generate an HMAC")
    p.add_argument("--message", required=True)
    p.add_argument("--key", required=True, help="Demo shared secret; avoid real secrets")
    p.add_argument("--algorithm", choices=("sha256", "sha512"), default="sha256")

    p = sub.add_parser("verify-hmac", help="Verify an HMAC")
    p.add_argument("--message", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--digest", required=True)
    p.add_argument("--algorithm", choices=("sha256", "sha512"), default="sha256")

    p = sub.add_parser("verify-file", help="Verify a file against a known checksum")
    p.add_argument("file")
    p.add_argument("--checksum", required=True)
    p.add_argument("--algorithm", choices=("sha256", "sha512"), default="sha256")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "hash-text":
            print(f"{args.algorithm.upper()}: {hash_text(args.text, args.algorithm)}")
        elif args.command == "hash-file":
            print(f"{args.algorithm.upper()}: {hash_file(args.file, args.algorithm)}")
        elif args.command == "salt":
            print(f"Salt ({args.length} bytes): {generate_salt(args.length)}")
        elif args.command == "derive":
            salt = args.salt or generate_salt()
            print(f"Salt: {salt}")
            print(f"PBKDF2-HMAC-SHA256 key: {derive_key(args.password, salt, args.iterations, args.length)}")
            print(f"Iterations: {args.iterations}")
        elif args.command == "hmac":
            print(f"HMAC-{args.algorithm.upper()}: {create_hmac(args.message, args.key, args.algorithm)}")
        elif args.command == "verify-hmac":
            valid = verify_hmac(args.message, args.key, args.digest, args.algorithm)
            print("HMAC VALID" if valid else "HMAC INVALID")
            return 0 if valid else 1
        elif args.command == "verify-file":
            valid = verify_file_checksum(args.file, args.checksum, args.algorithm)
            print("CHECKSUM MATCH" if valid else "CHECKSUM MISMATCH")
            return 0 if valid else 1
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
