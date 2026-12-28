"""Account-scoped multi-factor authentication management endpoints."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.auth import Principal
from app.database import get_session
from app.identity import (
    _enforce_account_rate_limit,
    _verify_password,
    record_audit_event,
    require_roles,
)
from app.mfa import (
    MFAAlreadyEnabledError,
    MFAEnrollmentRequiredError,
    MFAInvalidCodeError,
    confirm_enrollment,
    credential_for_user,
    disable_mfa,
    recovery_codes_remaining,
    regenerate_recovery_codes,
    start_enrollment,
    verify_second_factor,
)
from app.mfa_crypto import MFAConfigurationError, MFAInvalidCiphertextError, build_totp_uri
from app.models import User, UserSession
from app.schemas import (
    IdentityActionOut,
    MFACodeRequest,
    MFADisableRequest,
    MFAEnrollmentOut,
    MFAEnrollmentRequest,
    MFARecoveryCodeRegenerateRequest,
    MFARecoveryCodesOut,
    MFAStatusOut,
)

router = APIRouter(prefix="/api/v1", tags=["mfa"])

MFA_UNAVAILABLE_DETAIL = "Multi-factor authentication is temporarily unavailable"


def _require_session_user(principal: Principal) -> User:
    if principal.user is None or principal.session is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="An organisation user session is required",
        )
    return principal.user


def _mfa_unavailable() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=MFA_UNAVAILABLE_DETAIL,
        headers={"Retry-After": "5", "Cache-Control": "no-store"},
    )


@router.post(
    "/auth/mfa/enrollment",
    response_model=MFAEnrollmentOut,
    status_code=status.HTTP_200_OK,
)
def start_mfa_enrollment(
    payload: MFAEnrollmentRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_roles("owner", "admin", "member", "viewer")),
    db: Session = Depends(get_session),
) -> MFAEnrollmentOut:
    user = _require_session_user(principal)
    _enforce_account_rate_limit(
        request,
        bucket_name="auth-mfa-enrollment-user",
        client_address=user.id,
        limit=5,
        window_seconds=300,
    )
    if not _verify_password(user.password_hash, payload.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    try:
        _credential, secret = start_enrollment(db, user=user)
    except MFAAlreadyEnabledError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Multi-factor authentication is already enabled",
        ) from exc
    except (MFAConfigurationError, MFAInvalidCiphertextError) as exc:
        db.rollback()
        raise _mfa_unavailable() from exc

    otpauth_uri = build_totp_uri(secret, account_email=user.email)
    record_audit_event(
        db,
        principal.organization_id,
        "mfa.enrollment_started",
        "user",
        user.id,
        principal=principal,
        details={"method": "totp"},
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return MFAEnrollmentOut(secret=secret, otpauth_uri=otpauth_uri)


@router.post(
    "/auth/mfa/enrollment/confirm",
    response_model=MFARecoveryCodesOut,
    status_code=status.HTTP_200_OK,
)
def confirm_mfa_enrollment(
    payload: MFACodeRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_roles("owner", "admin", "member", "viewer")),
    db: Session = Depends(get_session),
) -> MFARecoveryCodesOut:
    user = _require_session_user(principal)
    _enforce_account_rate_limit(
        request,
        bucket_name="auth-mfa-enrollment-confirm-user",
        client_address=user.id,
        limit=5,
        window_seconds=300,
    )
    if not _verify_password(user.password_hash, payload.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    try:
        credential, recovery_codes = confirm_enrollment(db, user_id=user.id, code=payload.code)
    except MFAEnrollmentRequiredError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="MFA enrollment has not been started",
        ) from exc
    except MFAAlreadyEnabledError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Multi-factor authentication is already enabled",
        ) from exc
    except MFAInvalidCodeError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid authentication code",
        ) from exc
    except (MFAConfigurationError, MFAInvalidCiphertextError) as exc:
        db.rollback()
        raise _mfa_unavailable() from exc

    revoked_sessions = db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(UTC))
        .execution_options(synchronize_session=False)
    )
    record_audit_event(
        db,
        principal.organization_id,
        "mfa.enabled",
        "user",
        user.id,
        principal=principal,
        details={
            "method": "totp",
            "recovery_code_count": len(recovery_codes),
            "sessions_revoked": int(revoked_sessions.rowcount or 0),
        },
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return MFARecoveryCodesOut(
        enabled_at=credential.confirmed_at,
        recovery_codes=recovery_codes,
        remaining_recovery_codes=len(recovery_codes),
    )


@router.get(
    "/auth/mfa/status",
    response_model=MFAStatusOut,
    status_code=status.HTTP_200_OK,
)
def get_mfa_status(
    response: Response,
    principal: Principal = Depends(require_roles("owner", "admin", "member", "viewer")),
    db: Session = Depends(get_session),
) -> MFAStatusOut:
    user = _require_session_user(principal)
    credential = credential_for_user(db, user.id)
    enabled = credential is not None and credential.confirmed_at is not None
    pending_enrollment = credential is not None and credential.confirmed_at is None
    remaining = 0
    if enabled and credential is not None:
        remaining = recovery_codes_remaining(db, credential_id=credential.id)
    response.headers["Cache-Control"] = "no-store"
    return MFAStatusOut(
        enabled=enabled,
        enabled_at=credential.confirmed_at if enabled and credential is not None else None,
        pending_enrollment=pending_enrollment,
        recovery_codes_remaining=remaining,
    )


@router.post(
    "/auth/mfa/recovery-codes/regenerate",
    response_model=MFARecoveryCodesOut,
    status_code=status.HTTP_200_OK,
)
def regenerate_mfa_recovery_codes(
    payload: MFARecoveryCodeRegenerateRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_roles("owner", "admin", "member", "viewer")),
    db: Session = Depends(get_session),
) -> MFARecoveryCodesOut:
    user = _require_session_user(principal)
    _enforce_account_rate_limit(
        request,
        bucket_name="auth-mfa-recovery-regenerate-user",
        client_address=user.id,
        limit=5,
        window_seconds=900,
    )
    if not _verify_password(user.password_hash, payload.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    try:
        credential, recovery_codes = regenerate_recovery_codes(
            db, user_id=user.id, code=payload.code
        )
    except MFAEnrollmentRequiredError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Multi-factor authentication is not enabled",
        ) from exc
    except MFAInvalidCodeError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid authentication code",
        ) from exc
    except (MFAConfigurationError, MFAInvalidCiphertextError) as exc:
        db.rollback()
        raise _mfa_unavailable() from exc

    record_audit_event(
        db,
        principal.organization_id,
        "mfa.recovery_codes_regenerated",
        "user",
        user.id,
        principal=principal,
        details={"recovery_code_count": len(recovery_codes)},
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return MFARecoveryCodesOut(
        enabled_at=credential.confirmed_at,
        recovery_codes=recovery_codes,
        remaining_recovery_codes=len(recovery_codes),
    )


@router.post(
    "/auth/mfa/disable",
    response_model=IdentityActionOut,
    status_code=status.HTTP_200_OK,
)
def disable_mfa_for_current_user(
    payload: MFADisableRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_roles("owner", "admin", "member", "viewer")),
    db: Session = Depends(get_session),
) -> IdentityActionOut:
    user = _require_session_user(principal)
    _enforce_account_rate_limit(
        request,
        bucket_name="auth-mfa-disable-user",
        client_address=user.id,
        limit=5,
        window_seconds=900,
    )
    if not _verify_password(user.password_hash, payload.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    try:
        _credential, method = verify_second_factor(
            db,
            user_id=user.id,
            code=payload.code,
            allow_recovery=True,
        )
    except MFAEnrollmentRequiredError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Multi-factor authentication is not enabled",
        ) from exc
    except MFAInvalidCodeError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid authentication code",
        ) from exc
    except (MFAConfigurationError, MFAInvalidCiphertextError) as exc:
        db.rollback()
        raise _mfa_unavailable() from exc
    try:
        revoked_count = disable_mfa(db, user_id=user.id)
    except MFAEnrollmentRequiredError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Multi-factor authentication is not enabled",
        ) from exc

    record_audit_event(
        db,
        principal.organization_id,
        "mfa.disabled",
        "user",
        user.id,
        principal=principal,
        details={"method": method, "challenges_revoked": revoked_count},
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return IdentityActionOut(detail="Multi-factor authentication disabled.")
