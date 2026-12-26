"""Replacing a forgotten password with a single-use link token.

A password reset always revokes every session of the user, as the OWASP
Forgot Password Cheat Sheet recommends. better-auth leaves them alive unless
``revokeSessionsOnPasswordReset`` is set; this module chooses the safe default.
"""

from __future__ import annotations

from dataclasses import replace

from nexy_auth.email_password import checked_password, normalize_email
from nexy_auth.errors import InvalidTokenError
from nexy_auth.models import VerificationPurpose
from nexy_auth.ports import (
    CredentialStore,
    Mailer,
    PasswordHasher,
    UserStore,
)
from nexy_auth.session import SessionService
from nexy_auth.tokens import OneTimeTokens


class PasswordResetService:
    """Request a reset link and apply the new password."""

    def __init__(
        self,
        users: UserStore,
        credentials: CredentialStore,
        sessions: SessionService,
        tokens: OneTimeTokens,
        mailer: Mailer,
        hasher: PasswordHasher,
    ) -> None:
        self._users = users
        self._credentials = credentials
        self._sessions = sessions
        self._tokens = tokens
        self._mailer = mailer
        self._hasher = hasher

    def request(self, email: str) -> None:
        """Mail a reset token to a known address, and answer the same otherwise."""
        user = self._users.find_by_email(normalize_email(email))
        if user is None:
            return
        token = self._tokens.issue(user.id, VerificationPurpose.PASSWORD_RESET)
        self._mailer.send_password_reset(to=user.email, token=token)

    def reset(self, token_value: str, new_password: str) -> None:
        """Set the new password, spend the token and revoke every session."""
        checked_password(new_password)
        record = self._tokens.consume(token_value, VerificationPurpose.PASSWORD_RESET)
        credential = self._credentials.find_by_user_id(record.user_id)
        if credential is None:
            raise InvalidTokenError
        password_hash = self._hasher.hash(new_password)
        self._credentials.update(replace(credential, password_hash=password_hash))
        self._sessions.revoke_all(record.user_id)
