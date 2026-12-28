import secrets
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import Principal, hash_token, require_bootstrap_key, require_principal
from app.config import get_settings
from app.database import get_session
from app.models import (
    AuditEvent,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    User,
    UserSession,
)
from app.rate_limiting import consume_rate_limit
from app.schemas import (
    AuditEventOut,
    AuthSessionOut,
    BootstrapOwnerCreate,
    CurrentIdentityOut,
    InvitationAccept,
    InvitationCreate,
    InvitationIssuedOut,
    InvitationOut,
    LoginRequest,
    MembershipOut,
    MembershipRoleUpdate,
    OrganizationOut,
    UserOut,
)

router = APIRouter(prefix="/api/v1", tags=["identity"])
password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, type=Type.ID)
SESSION_LIFETIME = timedelta(hours=12)

# Fixed-cost Argon2id verification for nonexistent or disabled accounts.
DUMMY_PASSWORD_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=2$mYmNDq0Qssi9iMhgFFjNuw$"
    "JHXOyK5kW0Tv6rFavEyDpyWMC9gsyX0iH7L4u78DvXU"
)
INVITATION_LIFETIME = timedelta(hours=72)


def _invalid_credentials() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid email, password or organisation",
    )


def _verify_password(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _issue_session(
    db: Session,
    user: User,
    organization_id: str,
) -> tuple[str, datetime]:
    token = f"ogns_{secrets.token_urlsafe(32)}"
    expires_at = datetime.now(UTC) + SESSION_LIFETIME
    db.add(
        UserSession(
            user_id=user.id,
            organization_id=organization_id,
            token_hash=hash_token(token),
            created_at=datetime.now(UTC),
            expires_at=expires_at,
        )
    )
    db.flush()
    return token, expires_at


def record_audit_event(
    db: Session,
    organization_id: str,
    action: str,
    target_type: str,
    target_id: str | None,
    *,
    principal: Principal | None = None,
    actor_user_id: str | None = None,
    details: dict | None = None,
) -> None:
    db.add(
        AuditEvent(
            organization_id=organization_id,
            actor_user_id=(
                principal.user.id
                if principal is not None and principal.user is not None
                else actor_user_id
            ),
            actor_api_key_id=(
                principal.api_key.id
                if principal is not None and principal.api_key is not None
                else None
            ),
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details or {},
            created_at=datetime.now(UTC),
        )
    )


def require_roles(*roles: str):
    def dependency(principal: Principal = Depends(require_principal)) -> Principal:
        if principal.user is None or principal.membership is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="An organisation user session is required",
            )
        if principal.membership.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your organisation role does not permit this action",
            )
        return principal

    return dependency


def _auth_response(
    token: str,
    expires_at: datetime,
    user: User,
    organization: Organization,
    role: str,
) -> AuthSessionOut:
    return AuthSessionOut(
        token=token,
        expires_at=expires_at,
        user=UserOut.model_validate(user),
        organization=OrganizationOut.model_validate(organization),
        role=role,
    )


def _membership_or_404(
    db: Session,
    membership_id: str,
    organization_id: str,
) -> OrganizationMembership:
    membership = db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.id == membership_id,
            OrganizationMembership.organization_id == organization_id,
        )
    )
    if membership is None:
        raise HTTPException(status_code=404, detail="Organisation membership not found")
    return membership


def _may_manage_target(principal: Principal, target_role: str) -> bool:
    if principal.membership is None:
        return False
    if principal.membership.role == "owner":
        return True
    return principal.membership.role == "admin" and target_role in {"member", "viewer"}


def _ensure_another_owner(
    db: Session,
    organization_id: str,
    target: OrganizationMembership,
) -> None:
    if target.role != "owner":
        return
    other_owner_id = db.scalar(
        select(OrganizationMembership.id).where(
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.role == "owner",
            OrganizationMembership.id != target.id,
        )
    )
    if other_owner_id is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The organisation must retain at least one owner",
        )


@router.post(
    "/auth/bootstrap-owner",
    response_model=AuthSessionOut,
    status_code=status.HTTP_201_CREATED,
    tags=["authentication"],
)
def bootstrap_owner(
    payload: BootstrapOwnerCreate,
    db: Session = Depends(get_session),
    _bootstrap: None = Depends(require_bootstrap_key),
) -> AuthSessionOut:
    organization = db.scalar(
        select(Organization).where(Organization.slug == payload.organization_slug).with_for_update()
    )
    if organization is None:
        raise HTTPException(status_code=404, detail="Organisation not found")

    existing_membership = db.scalar(
        select(OrganizationMembership.id)
        .where(OrganizationMembership.organization_id == organization.id)
        .limit(1)
    )
    if existing_membership is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An organisation owner has already been configured",
        )

    user = db.scalar(select(User).where(User.email == str(payload.email).lower()))
    if user is None:
        user = User(
            email=str(payload.email).lower(),
            display_name=payload.display_name,
            password_hash=password_hasher.hash(payload.password),
            created_at=datetime.now(UTC),
        )
        db.add(user)
        db.flush()
    elif user.disabled_at is not None or not _verify_password(user.password_hash, payload.password):
        raise _invalid_credentials()

    membership = OrganizationMembership(
        organization_id=organization.id,
        user_id=user.id,
        role="owner",
        created_by_user_id=user.id,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    db.add(membership)
    token, expires_at = _issue_session(db, user, organization.id)
    record_audit_event(
        db,
        organization.id,
        "identity.owner_bootstrapped",
        "user",
        user.id,
        actor_user_id=user.id,
        details={"role": "owner"},
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An organisation owner has already been configured",
        ) from exc
    db.refresh(user)
    return _auth_response(token, expires_at, user, organization, "owner")


@router.post(
    "/auth/login",
    response_model=AuthSessionOut,
    tags=["authentication"],
)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_session),
) -> AuthSessionOut:
    # A separate HMAC-pseudonymised bucket prevents attackers rotating source
    # addresses to make unlimited guesses against one account identifier.
    try:
        account_decision = consume_rate_limit(
            request.app.state.rate_limit_session_factory,
            bucket_name="auth-login-account",
            client_address=str(payload.email).strip().lower(),
            limit=8,
            window_seconds=15 * 60,
            hash_key=get_settings().ognivar_rate_limit_hash_key,
        )
        if not account_decision.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many login attempts for this account. Try again later.",
                headers={
                    "Retry-After": str(account_decision.retry_after_seconds),
                    "Cache-Control": "no-store",
                },
            )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Request protection is temporarily unavailable",
            headers={"Retry-After": "5", "Cache-Control": "no-store"},
        ) from exc

    organization = db.scalar(
        select(Organization).where(Organization.slug == payload.organization_slug)
    )
    user = db.scalar(select(User).where(User.email == str(payload.email).lower()))

    # Always perform one Argon2id verification, even when the account or tenant
    # does not exist. This keeps the expensive password-check path comparable.
    usable_user = user is not None and user.disabled_at is None
    password_hash = user.password_hash if usable_user else DUMMY_PASSWORD_HASH
    password_valid = _verify_password(password_hash, payload.password)
    if organization is None or not usable_user or not password_valid:
        raise _invalid_credentials()

    membership = db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.organization_id == organization.id,
            OrganizationMembership.user_id == user.id,
        )
    )
    if membership is None:
        raise _invalid_credentials()

    token, expires_at = _issue_session(db, user, organization.id)
    record_audit_event(
        db,
        organization.id,
        "identity.session_created",
        "user_session",
        None,
        actor_user_id=user.id,
        details={"role": membership.role},
    )
    db.commit()
    return _auth_response(token, expires_at, user, organization, membership.role)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT, tags=["authentication"])
def logout(
    principal: Principal = Depends(require_roles("owner", "admin", "member", "viewer")),
    db: Session = Depends(get_session),
) -> None:
    if principal.session is None:
        raise _invalid_credentials()
    principal.session.revoked_at = datetime.now(UTC)
    record_audit_event(
        db,
        principal.organization_id,
        "identity.session_revoked",
        "user_session",
        principal.session.id,
        principal=principal,
    )
    db.commit()


@router.get("/auth/me", response_model=CurrentIdentityOut, tags=["authentication"])
def current_identity(
    principal: Principal = Depends(require_roles("owner", "admin", "member", "viewer")),
    db: Session = Depends(get_session),
) -> CurrentIdentityOut:
    if principal.session is None:
        raise _invalid_credentials()
    organization = db.get(Organization, principal.organization_id)
    if organization is None:
        raise _invalid_credentials()
    return CurrentIdentityOut(
        user=UserOut.model_validate(principal.user),
        organization=OrganizationOut.model_validate(organization),
        role=principal.membership.role,
        session_expires_at=principal.session.expires_at,
    )


@router.post(
    "/invitations",
    response_model=InvitationIssuedOut,
    status_code=status.HTTP_201_CREATED,
    tags=["members"],
)
def create_invitation(
    payload: InvitationCreate,
    principal: Principal = Depends(require_roles("owner", "admin")),
    db: Session = Depends(get_session),
) -> InvitationIssuedOut:
    if principal.membership.role == "admin" and payload.role in {"owner", "admin"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admins may invite members and viewers only",
        )

    existing_user = db.scalar(select(User).where(User.email == str(payload.email).lower()))
    if existing_user is not None:
        existing_membership = db.scalar(
            select(OrganizationMembership.id).where(
                OrganizationMembership.organization_id == principal.organization_id,
                OrganizationMembership.user_id == existing_user.id,
            )
        )
        if existing_membership is not None:
            raise HTTPException(
                status_code=409,
                detail="This user is already an organisation member",
            )

    now = datetime.now(UTC)
    pending = db.scalar(
        select(OrganizationInvitation.id).where(
            OrganizationInvitation.organization_id == principal.organization_id,
            OrganizationInvitation.email == str(payload.email).lower(),
            OrganizationInvitation.accepted_at.is_(None),
            OrganizationInvitation.revoked_at.is_(None),
            OrganizationInvitation.expires_at > now,
        )
    )
    if pending is not None:
        raise HTTPException(status_code=409, detail="A pending invitation already exists")

    token = f"ogni_{secrets.token_urlsafe(32)}"
    invitation = OrganizationInvitation(
        organization_id=principal.organization_id,
        email=str(payload.email).lower(),
        role=payload.role,
        token_hash=hash_token(token),
        invited_by_user_id=principal.user.id,
        created_at=now,
        expires_at=now + INVITATION_LIFETIME,
    )
    db.add(invitation)
    db.flush()
    record_audit_event(
        db,
        principal.organization_id,
        "membership.invitation_created",
        "invitation",
        invitation.id,
        principal=principal,
        details={"email": invitation.email, "role": invitation.role},
    )
    db.commit()
    return InvitationIssuedOut(
        id=invitation.id,
        email=invitation.email,
        role=invitation.role,
        token=token,
        expires_at=invitation.expires_at,
    )


@router.get("/invitations", response_model=list[InvitationOut], tags=["members"])
def list_invitations(
    principal: Principal = Depends(require_roles("owner", "admin")),
    db: Session = Depends(get_session),
) -> list[OrganizationInvitation]:
    now = datetime.now(UTC)
    return list(
        db.scalars(
            select(OrganizationInvitation)
            .where(
                OrganizationInvitation.organization_id == principal.organization_id,
                OrganizationInvitation.accepted_at.is_(None),
                OrganizationInvitation.revoked_at.is_(None),
                OrganizationInvitation.expires_at > now,
            )
            .order_by(OrganizationInvitation.created_at.desc())
        )
    )


@router.delete(
    "/invitations/{invitation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["members"],
)
def revoke_invitation(
    invitation_id: str,
    principal: Principal = Depends(require_roles("owner", "admin")),
    db: Session = Depends(get_session),
) -> None:
    invitation = db.scalar(
        select(OrganizationInvitation).where(
            OrganizationInvitation.id == invitation_id,
            OrganizationInvitation.organization_id == principal.organization_id,
            OrganizationInvitation.accepted_at.is_(None),
        )
    )
    if invitation is None:
        raise HTTPException(status_code=404, detail="Invitation not found")
    if invitation.revoked_at is None:
        if principal.membership.role == "admin" and invitation.role in {"owner", "admin"}:
            raise HTTPException(
                status_code=403,
                detail="Admins cannot revoke owner/admin invitations",
            )
        invitation.revoked_at = datetime.now(UTC)
        record_audit_event(
            db,
            principal.organization_id,
            "membership.invitation_revoked",
            "invitation",
            invitation.id,
            principal=principal,
            details={"email": invitation.email, "role": invitation.role},
        )
        db.commit()


@router.post(
    "/invitations/accept",
    response_model=AuthSessionOut,
    status_code=status.HTTP_201_CREATED,
    tags=["members"],
)
def accept_invitation(
    payload: InvitationAccept,
    db: Session = Depends(get_session),
) -> AuthSessionOut:
    now = datetime.now(UTC)
    invitation = db.scalar(
        select(OrganizationInvitation)
        .where(
            OrganizationInvitation.token_hash == hash_token(payload.token),
            OrganizationInvitation.accepted_at.is_(None),
            OrganizationInvitation.revoked_at.is_(None),
            OrganizationInvitation.expires_at > now,
        )
        .with_for_update()
    )
    if invitation is None:
        raise HTTPException(
            status_code=400,
            detail="Invitation is invalid, expired or already used",
        )

    user = db.scalar(select(User).where(User.email == invitation.email))
    if user is None:
        if payload.display_name is None:
            raise HTTPException(
                status_code=422,
                detail="display_name is required when creating a new account",
            )
        user = User(
            email=invitation.email,
            display_name=payload.display_name,
            password_hash=password_hasher.hash(payload.password),
            created_at=now,
        )
        db.add(user)
        db.flush()
    elif user.disabled_at is not None or not _verify_password(user.password_hash, payload.password):
        raise _invalid_credentials()

    existing_membership = db.scalar(
        select(OrganizationMembership.id).where(
            OrganizationMembership.organization_id == invitation.organization_id,
            OrganizationMembership.user_id == user.id,
        )
    )
    if existing_membership is not None:
        raise HTTPException(status_code=409, detail="This user is already an organisation member")

    membership = OrganizationMembership(
        organization_id=invitation.organization_id,
        user_id=user.id,
        role=invitation.role,
        created_by_user_id=invitation.invited_by_user_id,
        created_at=now,
        updated_at=now,
    )
    db.add(membership)
    invitation.accepted_at = now
    token, expires_at = _issue_session(db, user, invitation.organization_id)
    record_audit_event(
        db,
        invitation.organization_id,
        "membership.invitation_accepted",
        "user",
        user.id,
        actor_user_id=user.id,
        details={"role": invitation.role, "invitation_id": invitation.id},
    )
    db.commit()
    organization = db.get(Organization, invitation.organization_id)
    return _auth_response(token, expires_at, user, organization, invitation.role)


@router.get("/members", response_model=list[MembershipOut], tags=["members"])
def list_members(
    principal: Principal = Depends(require_roles("owner", "admin")),
    db: Session = Depends(get_session),
) -> list[MembershipOut]:
    rows = db.execute(
        select(OrganizationMembership, User)
        .join(User, User.id == OrganizationMembership.user_id)
        .where(OrganizationMembership.organization_id == principal.organization_id)
        .order_by(OrganizationMembership.created_at.asc())
    ).all()
    return [
        MembershipOut(
            id=membership.id,
            user=UserOut.model_validate(user),
            role=membership.role,
            created_at=membership.created_at,
        )
        for membership, user in rows
    ]


@router.patch(
    "/members/{membership_id}",
    response_model=MembershipOut,
    tags=["members"],
)
def update_member_role(
    membership_id: str,
    payload: MembershipRoleUpdate,
    principal: Principal = Depends(require_roles("owner", "admin")),
    db: Session = Depends(get_session),
) -> MembershipOut:
    target = _membership_or_404(db, membership_id, principal.organization_id)
    if not _may_manage_target(principal, target.role):
        raise HTTPException(status_code=403, detail="You cannot manage this member's role")
    if principal.membership.role == "admin" and payload.role in {"owner", "admin"}:
        raise HTTPException(status_code=403, detail="Admins cannot assign owner/admin roles")
    previous_role = target.role
    if previous_role == "owner" and payload.role != "owner":
        _ensure_another_owner(db, principal.organization_id, target)
    target.role = payload.role
    target.updated_at = datetime.now(UTC)
    user = db.get(User, target.user_id)
    record_audit_event(
        db,
        principal.organization_id,
        "membership.role_changed",
        "membership",
        target.id,
        principal=principal,
        details={"user_id": target.user_id, "from": previous_role, "to": payload.role},
    )
    db.commit()
    return MembershipOut(
        id=target.id,
        user=UserOut.model_validate(user),
        role=target.role,
        created_at=target.created_at,
    )


@router.delete(
    "/members/{membership_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["members"],
)
def remove_member(
    membership_id: str,
    principal: Principal = Depends(require_roles("owner", "admin")),
    db: Session = Depends(get_session),
) -> None:
    target = _membership_or_404(db, membership_id, principal.organization_id)
    if not _may_manage_target(principal, target.role):
        raise HTTPException(status_code=403, detail="You cannot remove this member")
    _ensure_another_owner(db, principal.organization_id, target)
    db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == target.user_id,
            UserSession.organization_id == principal.organization_id,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(UTC))
    )
    record_audit_event(
        db,
        principal.organization_id,
        "membership.removed",
        "membership",
        target.id,
        principal=principal,
        details={"user_id": target.user_id, "role": target.role},
    )
    db.delete(target)
    db.commit()


@router.get("/audit-events", response_model=list[AuditEventOut], tags=["audit"])
def list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(require_roles("owner", "admin")),
    db: Session = Depends(get_session),
) -> list[AuditEvent]:
    return list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.organization_id == principal.organization_id)
            .order_by(AuditEvent.created_at.desc())
            .limit(limit)
        )
    )
