import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_session
from app.models import APIKey, OrganizationMembership, User, UserSession

API_KEY_SCOPES = frozenset(
    {
        "monitor:read",
        "monitor:write",
        "keys:manage",
        "notifications:read",
        "notifications:manage",
        "deployments:read",
        "deployments:manage",
        "telemetry:read",
        "telemetry:write",
        "slos:read",
        "slos:write",
        "oncall:read",
        "oncall:manage",
    }
)
ROLE_SCOPES = {
    "owner": API_KEY_SCOPES,
    "admin": API_KEY_SCOPES,
    "member": frozenset(
        {
            "monitor:read",
            "monitor:write",
            "telemetry:read",
            "telemetry:write",
            "slos:read",
            "slos:write",
            "oncall:read",
        }
    ),
    "viewer": frozenset({"monitor:read", "telemetry:read", "slos:read", "oncall:read"}),
}


@dataclass(frozen=True)
class Principal:
    organization_id: str
    scopes: frozenset[str]
    api_key: APIKey | None = None
    user: User | None = None
    membership: OrganizationMembership | None = None
    session: UserSession | None = None


def hash_token(value: str) -> str:
    """Hash high-entropy bearer tokens before storing them."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_api_key(value: str) -> str:
    """Hash a high-entropy API token for storage; plaintext is never persisted."""
    return hash_token(value)


def issue_api_key(organization_id: str, name: str, scopes: list[str]) -> tuple[str, APIKey]:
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


def _unauthorized() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")


def require_principal(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
    db: Session = Depends(get_session),
) -> Principal:
    if x_api_key and authorization:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either X-API-Key or Authorization, not both",
        )

    if x_api_key:
        key = db.scalar(
            select(APIKey).where(
                APIKey.key_prefix == x_api_key[:12],
                APIKey.revoked_at.is_(None),
            )
        )
        if key is None or not hmac.compare_digest(key.key_hash, hash_api_key(x_api_key)):
            raise _unauthorized()
        key.last_used_at = datetime.now(UTC)
        db.commit()
        return Principal(
            organization_id=key.organization_id,
            scopes=frozenset(key.scopes),
            api_key=key,
        )

    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token or " " in token:
        raise _unauthorized()

    session_record = db.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_token(token),
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > datetime.now(UTC),
        )
    )
    if session_record is None:
        raise _unauthorized()

    user = db.get(User, session_record.user_id)
    membership = db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.user_id == session_record.user_id,
            OrganizationMembership.organization_id == session_record.organization_id,
        )
    )
    if user is None or user.disabled_at is not None or membership is None:
        raise _unauthorized()

    session_record.last_used_at = datetime.now(UTC)
    db.commit()
    return Principal(
        organization_id=session_record.organization_id,
        scopes=ROLE_SCOPES.get(membership.role, frozenset()),
        user=user,
        membership=membership,
        session=session_record,
    )


def require_scope(scope: str) -> Callable:
    def dependency(principal: Principal = Depends(require_principal)) -> Principal:
        if scope not in principal.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Credential does not have the required permission: {scope}",
            )
        return principal

    return dependency


def require_bootstrap_key(
    x_bootstrap_key: str | None = Header(default=None, alias="X-OGNIVAR-Bootstrap-Key"),
) -> None:
    settings = get_settings()
    if not settings.bootstrap_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bootstrap provisioning is disabled",
        )
    expected = settings.ognivar_bootstrap_key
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
