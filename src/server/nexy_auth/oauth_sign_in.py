"""Find or create a user from an OAuth identity and open a session."""

from __future__ import annotations

from uuid import uuid4

from nexy_auth.email_password import normalize_email
from nexy_auth.errors import EmailNotVerifiedError
from nexy_auth.models import OAuthAccount, User
from nexy_auth.oauth import OAuthIdentity
from nexy_auth.ports import Clock, OAuthAccountStore, UserStore
from nexy_auth.session import IssuedSession, SessionService


class OAuthSignIn:
    """Turn a provider identity into one user and one session."""

    def __init__(
        self,
        users: UserStore,
        accounts: OAuthAccountStore,
        sessions: SessionService,
        clock: Clock,
    ) -> None:
        self._users = users
        self._accounts = accounts
        self._sessions = sessions
        self._clock = clock

    def sign_in(self, identity: OAuthIdentity) -> IssuedSession:
        """Sign the identity in, linking a user only if the provider verified the email."""
        account = self._accounts.find(identity.provider, identity.subject)
        if account is not None:
            return self._sessions.start(account.user_id)
        user = self._users.find_by_email(normalize_email(identity.email))
        if user is not None and not identity.email_verified:
            raise EmailNotVerifiedError
        if user is None:
            user = self._create_user(identity)
        self._link(user, identity)
        return self._sessions.start(user.id)

    def _create_user(self, identity: OAuthIdentity) -> User:
        now = self._clock.now()
        user = User(
            id=uuid4().hex,
            name=identity.name or identity.email,
            email=normalize_email(identity.email),
            email_verified=identity.email_verified,
            image=None,
            created_at=now,
            updated_at=now,
        )
        self._users.add(user)
        return user

    def _link(self, user: User, identity: OAuthIdentity) -> None:
        self._accounts.add(
            OAuthAccount(
                id=uuid4().hex,
                user_id=user.id,
                provider=identity.provider,
                subject=identity.subject,
                created_at=self._clock.now(),
            )
        )
