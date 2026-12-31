import secrets
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import Principal, hash_token, require_bootstrap_key, require_principal
from app.config import get_settings
from app.database import get_session
from app.email_notifications import enqueue_identity_email
from app.identity_tokens import generate_identity_token
from app.mfa import (
    MFAChallengeInvalidError,
    MFAEnrollmentRequiredError,
    MFAInvalidCodeError,
    active_credential,
    consume_login_challenge,
    create_login_challenge,
    find_valid_login_challenge,
    record_login_challenge_failure,
    revoke_user_challenges,
    verify_second_factor,
)
from app.mfa_crypto import (
    MFAConfigurationError,
    MFAInvalidCiphertextError,
    require_mfa_encryption_configured,
)
from app.models import (
    AuditEvent,
    EmailVerificationToken,
    IdentityEmailDelivery,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    PasswordResetToken,
    User,
    UserSession,
)
from app.rate_limiting import consume_rate_limit
from app.schemas import (
    AuditEventOut,
    AuthSessionOut,
    BootstrapOwnerCreate,
    CurrentIdentityOut,
    EmailVerificationConfirm,
    EmailVerificationRequest,
    IdentityActionOut,
    InvitationAccept,
    InvitationCreate,
    InvitationIssuedOut,
    InvitationOut,
    LoginRequest,
    MembershipOut,
    MembershipRoleUpdate,
    MFAChallengeOut,
    MFAVerifyRequest,
    OrganizationOut,
    PasswordResetConfirm,
    PasswordResetRequest,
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
EMAIL_VERIFICATION_REQUEST_DETAIL = (
    "If your email address requires verification, a verification message has been queued."
)
EMAIL_VERIFICATION_CONFIRM_DETAIL = "Email address verified."
EMAIL_VERIFICATION_INVALID_DETAIL = "Verification token is invalid, expired or already used"
PASSWORD_RESET_REQUEST_DETAIL = (
    "If an eligible account exists for that email, a password reset message has been queued."
)
PASSWORD_RESET_CONFIRM_DETAIL = "Password reset completed. Sign in with your new password."
PASSWORD_RESET_INVALID_DETAIL = "Password reset token is invalid, expired or already used"
IDENTITY_ACTION_UNAVAILABLE_DETAIL = "Identity actions are temporarily unavailable"
MFA_CHALLENGE_INVALID_DETAIL = "Invalid or expired multi-factor authentication challenge"
MFA_UNAVAILABLE_DETAIL = "Multi-factor authentication is temporarily unavailable"


def _invalid_identity_token(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)


def _mfa_unavailable() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=MFA_UNAVAILABLE_DETAIL,
        headers={"Retry-After": "5", "Cache-Control": "no-store"},
    )


def _verify_existing_user_mfa(db: Session, user: User, mfa_code: str | None) -> str | None:
    """Enforce the second factor for existing MFA-enabled users on session issuance."""
    if active_credential(db, user.id) is None:
        return None
    if mfa_code is None or not mfa_code.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA code is required",
        )
    try:
        _credential, method = verify_second_factor(
            db,
            user_id=user.id,
            code=mfa_code,
            allow_recovery=True,
        )
    except (MFAInvalidCodeError, MFAEnrollmentRequiredError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication code",
        ) from exc
    except (MFAConfigurationError, MFAInvalidCiphertextError) as exc:
        db.rollback()
        raise _mfa_unavailable() from exc
    return method


def _enforce_account_rate_limit(
    request: Request,
    *,
    bucket_name: str,
    client_address: str,
    limit: int,
    window_seconds: int,
) -> None:
    try:
        decision = consume_rate_limit(
            request.app.state.rate_limit_session_factory,
            bucket_name=bucket_name,
            client_address=client_address,
            limit=limit,
            window_seconds=window_seconds,
            hash_key=get_settings().ognivar_rate_limit_hash_key,
        )
        if not decision.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Try again later.",
                headers={
                    "Retry-After": str(decision.retry_after_seconds),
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


def _identity_token_key() -> str:
    key = get_settings().ognivar_identity_token_key
    if not key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=IDENTITY_ACTION_UNAVAILABLE_DETAIL,
            headers={"Retry-After": "5", "Cache-Control": "no-store"},
        )
    return key


def _record_account_audit(
    db: Session,
    user_id: str,
    action: str,
    *,
    actor_user_id: str | None = None,
    details: dict | None = None,
) -> int:
    organization_ids = list(
        dict.fromkeys(
            db.scalars(
                select(OrganizationMembership.organization_id)
                .where(OrganizationMembership.user_id == user_id)
                .order_by(OrganizationMembership.organization_id)
            )
        )
    )
    for organization_id in organization_ids:
        record_audit_event(
            db,
            organization_id,
            action,
            "user",
            user_id,
            actor_user_id=actor_user_id,
            details=details,
        )
    return len(organization_ids)


def _supersede_outstanding_tokens(
    db: Session,
    token_model,
    *,
    user_id: str,
    event_type: str,
    now: datetime,
) -> int:
    outstanding_ids = list(
        db.scalars(
            select(token_model.id).where(
                token_model.user_id == user_id,
                token_model.consumed_at.is_(None),
                token_model.revoked_at.is_(None),
            )
        )
    )
    if outstanding_ids:
        db.execute(
            update(token_model)
            .where(
                token_model.id.in_(outstanding_ids),
                token_model.consumed_at.is_(None),
                token_model.revoked_at.is_(None),
            )
            .values(revoked_at=now)
            .execution_options(synchronize_session=False)
        )
    db.execute(
        update(IdentityEmailDelivery)
        .where(
            IdentityEmailDelivery.user_id == user_id,
            IdentityEmailDelivery.event_type == event_type,
            IdentityEmailDelivery.status == "queued",
        )
        .values(
            status="cancelled",
            last_error="Superseded by a newer request",
            updated_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    return len(outstanding_ids)


def redeem_email_verification_token(
    db: Session,
    raw_token: str,
    *,
    now: datetime | None = None,
) -> User:
    """Consume a verification token once and mark the matching email verified."""
    current = now or datetime.now(UTC)
    token = db.scalar(
        select(EmailVerificationToken)
        .where(
            EmailVerificationToken.token_hash == hash_token(raw_token),
            EmailVerificationToken.consumed_at.is_(None),
            EmailVerificationToken.revoked_at.is_(None),
            EmailVerificationToken.expires_at > current,
        )
        .with_for_update()
    )
    if token is None:
        raise _invalid_identity_token(EMAIL_VERIFICATION_INVALID_DETAIL)
    user = db.scalar(
        select(User)
        .where(
            User.id == token.user_id,
            User.disabled_at.is_(None),
        )
        .with_for_update()
    )
    if user is None or user.email != token.email:
        db.rollback()
        raise _invalid_identity_token(EMAIL_VERIFICATION_INVALID_DETAIL)
    consumed = db.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.id == token.id,
            EmailVerificationToken.consumed_at.is_(None),
            EmailVerificationToken.revoked_at.is_(None),
            EmailVerificationToken.expires_at > current,
        )
        .values(consumed_at=current)
        .execution_options(synchronize_session=False)
    )
    if consumed.rowcount != 1:
        db.rollback()
        raise _invalid_identity_token(EMAIL_VERIFICATION_INVALID_DETAIL)
    user.email_verified_at = current
    db.execute(
        update(IdentityEmailDelivery)
        .where(
            IdentityEmailDelivery.user_id == user.id,
            IdentityEmailDelivery.event_type == "email_verification",
            IdentityEmailDelivery.token_id == token.id,
            IdentityEmailDelivery.status == "queued",
        )
        .values(
            status="cancelled",
            last_error="Verification link already used",
            updated_at=current,
        )
        .execution_options(synchronize_session=False)
    )
    _record_account_audit(
        db,
        user.id,
        "identity.email_verified",
        actor_user_id=user.id,
        details={"source": "email_verification_token"},
    )
    db.commit()
    return user


def redeem_password_reset_token(
    db: Session,
    raw_token: str,
    new_password: str,
    *,
    now: datetime | None = None,
) -> User:
    """Consume a reset token once, change the password and revoke every session."""
    current = now or datetime.now(UTC)
    token = db.scalar(
        select(PasswordResetToken)
        .where(
            PasswordResetToken.token_hash == hash_token(raw_token),
            PasswordResetToken.consumed_at.is_(None),
            PasswordResetToken.revoked_at.is_(None),
            PasswordResetToken.expires_at > current,
        )
        .with_for_update()
    )
    if token is None:
        raise _invalid_identity_token(PASSWORD_RESET_INVALID_DETAIL)
    user = db.scalar(
        select(User)
        .where(
            User.id == token.user_id,
            User.disabled_at.is_(None),
        )
        .with_for_update()
    )
    if user is None or user.email != token.email:
        db.rollback()
        raise _invalid_identity_token(PASSWORD_RESET_INVALID_DETAIL)
    consumed = db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.id == token.id,
            PasswordResetToken.consumed_at.is_(None),
            PasswordResetToken.revoked_at.is_(None),
            PasswordResetToken.expires_at > current,
        )
        .values(consumed_at=current)
        .execution_options(synchronize_session=False)
    )
    if consumed.rowcount != 1:
        db.rollback()
        raise _invalid_identity_token(PASSWORD_RESET_INVALID_DETAIL)
    user.password_hash = password_hasher.hash(new_password)
    revoked_sessions = db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=current)
        .execution_options(synchronize_session=False)
    )
    revoked_other_tokens = db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.id != token.id,
            PasswordResetToken.consumed_at.is_(None),
            PasswordResetToken.revoked_at.is_(None),
        )
        .values(revoked_at=current)
        .execution_options(synchronize_session=False)
    )
    db.execute(
        update(IdentityEmailDelivery)
        .where(
            IdentityEmailDelivery.user_id == user.id,
            IdentityEmailDelivery.event_type == "password_reset",
            IdentityEmailDelivery.status == "queued",
        )
        .values(
            status="cancelled",
            last_error="Password reset token is no longer active",
            updated_at=current,
        )
        .execution_options(synchronize_session=False)
    )
    mfa_challenges_revoked = revoke_user_challenges(db, user_id=user.id, now=current)
    sessions_revoked = revoked_sessions.rowcount or 0
    other_tokens_revoked = revoked_other_tokens.rowcount or 0
    _record_account_audit(
        db,
        user.id,
        "identity.password_reset_completed",
        actor_user_id=user.id,
        details={
            "sessions_revoked": sessions_revoked,
            "other_reset_tokens_revoked": other_tokens_revoked,
            "mfa_challenges_revoked": mfa_challenges_revoked,
        },
    )
    if other_tokens_revoked:
        _record_account_audit(
            db,
            user.id,
            "identity.password_reset_tokens_revoked",
            actor_user_id=user.id,
            details={
                "revoked_count": other_tokens_revoked,
                "reason": "password_reset_completed",
            },
        )
    db.commit()
    return user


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


def _lock_organization_membership_changes(db: Session, organization_id: str) -> None:
    """Serialize membership administration so owner invariants survive concurrent requests."""
    organization_id_locked = db.scalar(
        select(Organization.id)
        .where(Organization.id == organization_id)
        .with_for_update()
    )
    if organization_id_locked is None:
        raise HTTPException(status_code=404, detail="Organisation not found")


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
    mfa_method: str | None = None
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
    else:
        mfa_method = _verify_existing_user_mfa(db, user, payload.mfa_code)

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
    bootstrap_details = {"role": "owner"}
    if mfa_method is not None:
        bootstrap_details["mfa_method"] = mfa_method
    record_audit_event(
        db,
        organization.id,
        "identity.owner_bootstrapped",
        "user",
        user.id,
        actor_user_id=user.id,
        details=bootstrap_details,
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
    response_model=AuthSessionOut | MFAChallengeOut,
    tags=["authentication"],
)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_session),
) -> AuthSessionOut | MFAChallengeOut:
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

    if active_credential(db, user.id) is None:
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

    try:
        require_mfa_encryption_configured()
        challenge, raw_token = create_login_challenge(
            db,
            user_id=user.id,
            organization_id=organization.id,
        )
    except MFAConfigurationError as exc:
        db.rollback()
        raise _mfa_unavailable() from exc
    record_audit_event(
        db,
        organization.id,
        "mfa.login_challenge_issued",
        "user",
        user.id,
        actor_user_id=user.id,
        details={
            "expires_at": challenge.expires_at.isoformat(),
            "methods": ["totp", "recovery_code"],
        },
    )
    db.commit()
    return MFAChallengeOut(
        challenge_token=raw_token,
        expires_at=challenge.expires_at,
    )


@router.post(
    "/auth/mfa/verify",
    response_model=AuthSessionOut,
    status_code=status.HTTP_200_OK,
    tags=["authentication"],
)
def verify_mfa_login(
    payload: MFAVerifyRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_session),
) -> AuthSessionOut:
    now = datetime.now(UTC)
    try:
        require_mfa_encryption_configured()
    except MFAConfigurationError as exc:
        db.rollback()
        raise _mfa_unavailable() from exc
    try:
        challenge = find_valid_login_challenge(
            db,
            raw_token=payload.challenge_token,
            now=now,
        )
    except MFAChallengeInvalidError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=MFA_CHALLENGE_INVALID_DETAIL,
        ) from exc

    _enforce_account_rate_limit(
        request,
        bucket_name="auth-mfa-verify-account",
        client_address=challenge.user_id,
        limit=10,
        window_seconds=900,
    )

    user = db.get(User, challenge.user_id)
    membership = db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.organization_id == challenge.organization_id,
            OrganizationMembership.user_id == challenge.user_id,
        )
    )
    if user is None or user.disabled_at is not None or membership is None:
        challenge.revoked_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=MFA_CHALLENGE_INVALID_DETAIL,
        )

    try:
        _credential, method = verify_second_factor(
            db,
            user_id=user.id,
            code=payload.code,
            now=now,
        )
    except MFAInvalidCodeError as exc:
        record_login_challenge_failure(db, challenge=challenge, now=now)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=MFA_CHALLENGE_INVALID_DETAIL,
        ) from exc
    except MFAEnrollmentRequiredError as exc:
        challenge.revoked_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=MFA_CHALLENGE_INVALID_DETAIL,
        ) from exc
    except (MFAConfigurationError, MFAInvalidCiphertextError) as exc:
        db.rollback()
        raise _mfa_unavailable() from exc

    try:
        consume_login_challenge(db, challenge=challenge, now=now)
    except MFAChallengeInvalidError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=MFA_CHALLENGE_INVALID_DETAIL,
        ) from exc

    organization = db.get(Organization, challenge.organization_id)
    if organization is None:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=MFA_CHALLENGE_INVALID_DETAIL,
        )

    token, expires_at = _issue_session(db, user, challenge.organization_id)
    record_audit_event(
        db,
        challenge.organization_id,
        "mfa.login_verified",
        "user",
        user.id,
        actor_user_id=user.id,
        details={"method": method},
    )
    record_audit_event(
        db,
        challenge.organization_id,
        "identity.session_created",
        "user_session",
        None,
        actor_user_id=user.id,
        details={"role": membership.role, "mfa": True, "mfa_method": method},
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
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
    "/auth/email-verification/request",
    response_model=IdentityActionOut,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["authentication"],
)
def request_email_verification(
    request: Request,
    payload: EmailVerificationRequest | None = None,
    principal: Principal = Depends(require_roles("owner", "admin", "member", "viewer")),
    db: Session = Depends(get_session),
) -> IdentityActionOut:
    if principal.session is None:
        raise _invalid_credentials()
    _enforce_account_rate_limit(
        request,
        bucket_name="identity-email-verification-request-account",
        client_address=principal.user.id,
        limit=5,
        window_seconds=5 * 60,
    )
    user = db.scalar(select(User).where(User.id == principal.user.id).with_for_update())
    if user is None or user.disabled_at is not None:
        raise _invalid_credentials()
    if user.email_verified_at is not None:
        return IdentityActionOut(detail=EMAIL_VERIFICATION_REQUEST_DETAIL)

    key = _identity_token_key()
    settings = get_settings()
    now = datetime.now(UTC)
    superseded_count = _supersede_outstanding_tokens(
        db,
        EmailVerificationToken,
        user_id=user.id,
        event_type="email_verification",
        now=now,
    )
    expires_minutes = settings.email_verification_token_minutes
    token_id, _raw_token, token_hash = generate_identity_token("email_verification", key)
    expires_at = now + timedelta(minutes=expires_minutes)
    db.add(
        EmailVerificationToken(
            id=token_id,
            user_id=user.id,
            email=user.email,
            token_hash=token_hash,
            created_at=now,
            expires_at=expires_at,
        )
    )
    enqueue_identity_email(
        db,
        user_id=user.id,
        event_type="email_verification",
        token_id=token_id,
        expires_at=expires_at,
        expires_minutes=expires_minutes,
        occurred_at=now,
    )
    _record_account_audit(
        db,
        user.id,
        "identity.email_verification_requested",
        actor_user_id=user.id,
        details={
            "expires_at": expires_at.isoformat(),
            "superseded_tokens": superseded_count,
        },
    )
    if superseded_count:
        _record_account_audit(
            db,
            user.id,
            "identity.email_verification_tokens_superseded",
            actor_user_id=user.id,
            details={"revoked_count": superseded_count},
        )
    db.commit()
    return IdentityActionOut(detail=EMAIL_VERIFICATION_REQUEST_DETAIL)


@router.post(
    "/auth/email-verification/confirm",
    response_model=IdentityActionOut,
    tags=["authentication"],
)
def confirm_email_verification(
    payload: EmailVerificationConfirm,
    db: Session = Depends(get_session),
) -> IdentityActionOut:
    redeem_email_verification_token(db, payload.token)
    return IdentityActionOut(detail=EMAIL_VERIFICATION_CONFIRM_DETAIL)


@router.post(
    "/auth/password-reset/request",
    response_model=IdentityActionOut,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["authentication"],
)
def request_password_reset(
    payload: PasswordResetRequest,
    request: Request,
    db: Session = Depends(get_session),
) -> IdentityActionOut:
    _enforce_account_rate_limit(
        request,
        bucket_name="identity-password-reset-request-account",
        client_address=str(payload.email),
        limit=5,
        window_seconds=15 * 60,
    )
    key = _identity_token_key()
    settings = get_settings()
    now = datetime.now(UTC)
    user = db.scalar(
        select(User)
        .where(
            User.email == str(payload.email),
            User.disabled_at.is_(None),
            User.email_verified_at.is_not(None),
        )
        .with_for_update()
    )
    if user is None:
        return IdentityActionOut(detail=PASSWORD_RESET_REQUEST_DETAIL)

    superseded_count = _supersede_outstanding_tokens(
        db,
        PasswordResetToken,
        user_id=user.id,
        event_type="password_reset",
        now=now,
    )
    expires_minutes = settings.password_reset_token_minutes
    token_id, _raw_token, token_hash = generate_identity_token("password_reset", key)
    expires_at = now + timedelta(minutes=expires_minutes)
    db.add(
        PasswordResetToken(
            id=token_id,
            user_id=user.id,
            email=user.email,
            token_hash=token_hash,
            created_at=now,
            expires_at=expires_at,
        )
    )
    enqueue_identity_email(
        db,
        user_id=user.id,
        event_type="password_reset",
        token_id=token_id,
        expires_at=expires_at,
        expires_minutes=expires_minutes,
        occurred_at=now,
    )
    _record_account_audit(
        db,
        user.id,
        "identity.password_reset_requested",
        actor_user_id=user.id,
        details={
            "expires_at": expires_at.isoformat(),
            "superseded_tokens": superseded_count,
        },
    )
    if superseded_count:
        _record_account_audit(
            db,
            user.id,
            "identity.password_reset_tokens_superseded",
            actor_user_id=user.id,
            details={"revoked_count": superseded_count},
        )
    db.commit()
    return IdentityActionOut(detail=PASSWORD_RESET_REQUEST_DETAIL)


@router.post(
    "/auth/password-reset/confirm",
    response_model=IdentityActionOut,
    tags=["authentication"],
)
def confirm_password_reset(
    payload: PasswordResetConfirm,
    db: Session = Depends(get_session),
) -> IdentityActionOut:
    redeem_password_reset_token(db, payload.token, payload.password)
    return IdentityActionOut(detail=PASSWORD_RESET_CONFIRM_DETAIL)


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
    existing_user = user is not None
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

    mfa_method = _verify_existing_user_mfa(db, user, payload.mfa_code) if existing_user else None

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
    invitation_details = {"role": invitation.role, "invitation_id": invitation.id}
    if mfa_method is not None:
        invitation_details["mfa_method"] = mfa_method
    record_audit_event(
        db,
        invitation.organization_id,
        "membership.invitation_accepted",
        "user",
        user.id,
        actor_user_id=user.id,
        details=invitation_details,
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
    _lock_organization_membership_changes(db, principal.organization_id)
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
    _lock_organization_membership_changes(db, principal.organization_id)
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
