import hashlib
import hmac
import secrets
from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_session
from app.models import APIKey

API_KEY_SCOPES = frozenset({"monitor:read", "monitor:write", "keys:manage"})


def hash_api_key(value: str) -> str:
    """Hash a high-entropy API token for storage; plaintext is never persisted."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def issue_api_key(
    organization_id: str, name: str, scopes: list[str]
) -> tuple[str, APIKey]:
    """Create a one-time token and its database representation."""
    plaintext = f"ogn_{secrets.token_urlsafe(32)}"
    key = APIKey(
        organization_id=organization_id,
        name=name,
        key_prefix=plaintext[:12],
        key_hash=hash_api_key(plaintext),
        scopes=list(scopes),
        created_at=datetime.now(UTC),
    )
    return plaintext, key


def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_session),
) -> APIKey:
    if not x_api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key required")

    key = db.scalar(
        select(APIKey).where(
            APIKey.key_prefix == x_api_key[:12],
            APIKey.revoked_at.is_(None),
        )
    )
    if key is None or not hmac.compare_digest(key.key_hash, hash_api_key(x_api_key)):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")

    key.last_used_at = datetime.now(UTC)
    db.commit()
    return key


def require_scope(scope: str) -> Callable:
    def dependency(api_key: APIKey = Depends(require_api_key)) -> APIKey:
        if scope not in api_key.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"API key does not have the required scope: {scope}",
            )
        return api_key

    return dependency


def require_bootstrap_key(
    x_bootstrap_key: str | None = Header(default=None, alias="X-OGNIVAR-Bootstrap-Key"),
) -> None:
    expected = get_settings().ognivar_bootstrap_key
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Bootstrap provisioning is not configured",
        )
    if x_bootstrap_key is None or not hmac.compare_digest(x_bootstrap_key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid bootstrap key",
        )
