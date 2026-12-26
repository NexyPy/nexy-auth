"""Authentication for Nexy apps, in the database the project already has."""

from nexy_auth.email_password import EmailPasswordService
from nexy_auth.errors import AuthError
from nexy_auth.password import Argon2idHasher
from nexy_auth.session import SessionService
from nexy_auth.sqlite_stores import SqliteAuthStores

__version__ = "0.1.0"

__all__ = [
    "Argon2idHasher",
    "AuthError",
    "EmailPasswordService",
    "SessionService",
    "SqliteAuthStores",
    "__version__",
]
