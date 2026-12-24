from __future__ import annotations

"""
Authentication, PBKDF2 password hashing, RFC 6238 TOTP 2FA, and session helpers
built purely on the Python 3.12 standard library.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse
from typing import Optional, Tuple


PBKDF2_ITERATIONS = 260_000
TOTP_PERIOD = 30
TOTP_DIGITS = 6
ISSUER_NAME = "CloudPort Sentinel"


MIN_PASSWORD_LENGTH = 10


def validate_password_strength(password: str) -> None:
    """Enforce strong password policy: >=10 chars with uppercase, lowercase, and digit."""
    if len(password) < MIN_PASSWORD_LENGTH or len(password) > 128:
        raise ValueError(f"รหัสผ่านต้องยาวอย่างน้อย {MIN_PASSWORD_LENGTH} ตัวอักษร (สูงสุด 128 ตัวอักษร)")
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    if not (has_upper and has_lower and has_digit):
        raise ValueError("รหัสผ่านต้องประกอบด้วยตัวพิมพ์ใหญ่ (A-Z), ตัวพิมพ์เล็ก (a-z) และตัวเลข (0-9) อย่างน้อยอย่างละ 1 ตัว")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iter_str, salt_hex, hash_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def generate_totp_secret() -> str:
    # 160-bit secret (standard for Google Authenticator / Microsoft Authenticator)
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _normalize_b32(secret: str) -> bytes:
    cleaned = secret.strip().replace(" ", "").upper()
    pad = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad), casefold=True)


def generate_totp_code(secret: str, for_time: Optional[float] = None, step_offset: int = 0) -> str:
    key = _normalize_b32(secret)
    ts = time.time() if for_time is None else for_time
    counter = int(ts // TOTP_PERIOD) + step_offset
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**TOTP_DIGITS)).zfill(TOTP_DIGITS)


def verify_totp_code(
    secret: str,
    code: str,
    window: int = 1,
    last_used_step: Optional[int] = None,
    for_time: Optional[float] = None,
) -> Tuple[bool, Optional[int]]:
    """
    Verify a 6-digit TOTP code within +/- `window` 30-second steps.
    Returns (is_valid, matched_step) and rejects replayed steps <= last_used_step.
    """
    cleaned = "".join(ch for ch in str(code) if ch.isdigit())
    if len(cleaned) != TOTP_DIGITS:
        return False, None

    ts = time.time() if for_time is None else for_time
    current_step = int(ts // TOTP_PERIOD)
    for delta in range(-window, window + 1):
        step = current_step + delta
        if last_used_step is not None and step <= last_used_step:
            continue
        expected = generate_totp_code(secret, for_time=ts, step_offset=delta)
        if hmac.compare_digest(cleaned, expected):
            return True, step
    return False, None


def build_otpauth_uri(username: str, secret: str, issuer: str = ISSUER_NAME) -> str:
    label = urllib.parse.quote(f"{issuer}:{username}")
    issuer_q = urllib.parse.quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={issuer_q}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
