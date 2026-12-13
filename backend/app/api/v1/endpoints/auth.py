from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.audit.service import record_audit
from app.core.config import settings
from app.core.dependencies import get_current_user
from app.core.mfa import (
    generate_totp_secret,
    provisioning_uri,
    verify_totp,
)
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    verify_password,
)
from app.db.session import get_db
from app.models.user import User
from app.schemas.user import (
    MfaCodeRequest,
    MfaDisableRequest,
    MfaSetupResponse,
    Token,
    TokenData,
    UserResponse,
)

router = APIRouter()

MFA_HEADER = "X-MFA-Code"


def authenticate_user(db: Session, username: str, password: str) -> User | None:
    """Authenticate a user by username and password."""
    user = db.query(User).filter(User.username == username).first()
    if not user:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


def _audit_context(request: Request) -> dict:
    return {
        "ip_address": request.client.host if request.client else None,
        "user_agent": request.headers.get("user-agent"),
    }


def _audit_login(
    db: Session,
    request: Request,
    *,
    outcome: str,
    username: str | None = None,
    user: User | None = None,
    reason: str | None = None,
) -> None:
    """Record a login outcome without ever failing the request."""
    if not settings.AUDIT_LOG_ENABLED:
        return

    details: dict[str, str] = {"outcome": outcome}
    if username:
        details["username"] = username
    if reason:
        details["reason"] = reason

    record_audit(
        db=db,
        action="login",
        resource="auth",
        user_id=user.id if user else None,
        tenant_id=user.tenant_id if user else None,
        details=details,
        **_audit_context(request),
    )


@router.post("/login", response_model=Token)
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    otp_code: str | None = Header(default=None, alias=MFA_HEADER),
    db: Session = Depends(get_db),
):
    """Authenticate user and return access and refresh tokens.

    When the account has MFA enabled the current TOTP code must be supplied in
    the ``X-MFA-Code`` header.
    """
    user = authenticate_user(db, form_data.username, form_data.password)
    if not user:
        _audit_login(
            db,
            request,
            outcome="failure",
            username=form_data.username,
            reason="invalid_credentials",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        _audit_login(
            db, request, outcome="failure", user=user, reason="inactive"
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Inactive user",
        )

    if user.mfa_enabled:
        if not otp_code:
            _audit_login(
                db, request, outcome="failure", user=user, reason="mfa_required"
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA code required",
                headers={
                    "WWW-Authenticate": "Bearer",
                    "X-MFA-Required": "true",
                },
            )
        if not user.mfa_secret or not verify_totp(user.mfa_secret, otp_code):
            _audit_login(
                db, request, outcome="failure", user=user, reason="invalid_mfa_code"
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid MFA code",
                headers={
                    "WWW-Authenticate": "Bearer",
                    "X-MFA-Required": "true",
                },
            )

    access_token = create_access_token(subject=user.username)
    refresh_token = create_refresh_token(subject=user.username)

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()

    _audit_login(db, request, outcome="success", user=user)

    return Token(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh", response_model=Token)
def refresh_token(
    request: Request,
    token_data: TokenData,
    db: Session = Depends(get_db),
):
    """Refresh access token using a refresh token."""
    raw_token = token_data.refresh_token or token_data.username
    payload = decode_token(raw_token) if raw_token else None
    if not payload or payload.get("type") != "refresh":
        if settings.AUDIT_LOG_ENABLED:
            record_audit(
                db=db,
                action="token_refresh",
                resource="auth",
                details={"outcome": "failure", "reason": "invalid_token"},
                **_audit_context(request),
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    username = payload.get("sub")
    user = db.query(User).filter(User.username == username).first()
    if not user or not user.is_active:
        if settings.AUDIT_LOG_ENABLED:
            record_audit(
                db=db,
                action="token_refresh",
                resource="auth",
                user_id=user.id if user else None,
                tenant_id=user.tenant_id if user else None,
                details={"outcome": "failure", "reason": "user_unavailable"},
                **_audit_context(request),
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    access_token = create_access_token(subject=user.username)
    new_refresh_token = create_refresh_token(subject=user.username)

    if settings.AUDIT_LOG_ENABLED:
        record_audit(
            db=db,
            action="token_refresh",
            resource="auth",
            user_id=user.id,
            tenant_id=user.tenant_id,
            details={"username": user.username, "outcome": "success"},
            **_audit_context(request),
        )

    return Token(access_token=access_token, refresh_token=new_refresh_token)


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    """Get current authenticated user."""
    return current_user


@router.post("/mfa/setup", response_model=MfaSetupResponse)
def setup_mfa(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Generate a new TOTP secret for the authenticated user.

    The secret is stored but MFA stays disabled until a valid code is
    confirmed through ``POST /mfa/enable``.
    """
    if current_user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled; disable it before enrolling again",
        )

    secret = generate_totp_secret()
    current_user.mfa_secret = secret
    db.commit()

    return MfaSetupResponse(
        secret=secret,
        otpauth_uri=provisioning_uri(secret, current_user.username),
    )


@router.post("/mfa/enable", response_model=UserResponse)
def enable_mfa(
    payload: MfaCodeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Confirm the enrolled secret and turn MFA on."""
    if current_user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled",
        )
    if not current_user.mfa_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Start MFA setup before enabling it",
        )
    if not verify_totp(current_user.mfa_secret, payload.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid MFA code",
        )

    current_user.mfa_enabled = True
    db.commit()
    db.refresh(current_user)
    return current_user


@router.post("/mfa/disable", response_model=UserResponse)
def disable_mfa(
    payload: MfaDisableRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Disable MFA after confirming the account password and a current code."""
    if not current_user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is not enabled",
        )
    if not verify_password(payload.password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect password",
        )
    if not current_user.mfa_secret or not verify_totp(
        current_user.mfa_secret, payload.code
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid MFA code",
        )

    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    db.commit()
    db.refresh(current_user)
    return current_user
