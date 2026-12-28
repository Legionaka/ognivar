"""Cryptographically derived, hash-stored tokens for account lifecycle actions."""

import base64
import hashlib
import hmac
import secrets

from app.auth import hash_token

TOKEN_PREFIXES = {
    "email_verification": "ogev",
    "password_reset": "ogpr",
}


def derive_identity_token(purpose: str, token_id: str, key: str) -> str:
    prefix = TOKEN_PREFIXES.get(purpose)
    if prefix is None:
        raise ValueError(f"Unsupported identity token purpose: {purpose}")
    if not key:
        raise RuntimeError("An identity token signing key is not configured")
    digest = hmac.new(
        key.encode("utf-8"),
        f"ognivar-identity:{purpose}:{token_id}".encode(),
        hashlib.sha256,
    ).digest()
    signature = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"{prefix}_{token_id}_{signature}"


def generate_identity_token(purpose: str, key: str) -> tuple[str, str, str]:
    """Return a random token identifier, the derived raw token and its stored hash."""
    if purpose not in TOKEN_PREFIXES:
        raise ValueError(f"Unsupported identity token purpose: {purpose}")
    token_id = secrets.token_urlsafe(24)
    raw_token = derive_identity_token(purpose, token_id, key)
    return token_id, raw_token, hash_token(raw_token)
