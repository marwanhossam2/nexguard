"""Time-based one-time passwords (RFC 6238) using only the standard library.

This keeps MFA dependency-free while remaining compatible with common
authenticator applications (Google Authenticator, Aegis, 1Password, etc.).
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

DIGITS = 6
PERIOD_SECONDS = 30
SECRET_BYTES = 20


def generate_totp_secret() -> str:
    """Generate a base32 secret without padding."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii").rstrip("=")


def _decode_secret(secret: str) -> bytes:
    padding = "=" * ((8 - len(secret) % 8) % 8)
    return base64.b32decode(secret.upper() + padding)


def hotp(secret: str, counter: int) -> str:
    """Generate an HOTP value for a counter."""
    key = _decode_secret(secret)
    message = struct.pack(">Q", counter)
    digest = hmac.new(key, message, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % (10 ** DIGITS):0{DIGITS}d}"


def current_totp(secret: str, at_time: float | None = None) -> str:
    """Return the current code, primarily for tests and tooling."""
    timestamp = int(at_time if at_time is not None else time.time())
    return hotp(secret, timestamp // PERIOD_SECONDS)


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    """Verify a code, allowing one adjacent time step for clock skew."""
    normalized = (code or "").strip().replace(" ", "")
    if not secret or len(normalized) != DIGITS or not normalized.isdigit():
        return False

    counter = int(time.time()) // PERIOD_SECONDS
    try:
        for candidate in range(counter - window, counter + window + 1):
            if hmac.compare_digest(hotp(secret, candidate), normalized):
                return True
    except (ValueError, TypeError):
        return False
    return False


def provisioning_uri(secret: str, username: str, issuer: str = "NexGuard") -> str:
    """Build an otpauth:// URI for authenticator applications."""
    label = f"{quote(issuer)}:{quote(username)}"
    return (
        f"otpauth://totp/{label}"
        f"?secret={secret}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={DIGITS}&period={PERIOD_SECONDS}"
    )
