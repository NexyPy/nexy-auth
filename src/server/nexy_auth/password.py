"""Argon2id password hashing with the OWASP minimum work factors.

Source: OWASP Password Storage Cheat Sheet, Argon2id section, read on 2026-12-22.
It recommends m=19456 KiB, t=2 and p=1 as one of the equal-strength minimum
configurations. A hash carries its own parameters, so a later increase can be
applied by rehashing after a successful sign-in.
"""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

DEFAULT_MEMORY_COST_KIB = 19456
DEFAULT_TIME_COST = 2
DEFAULT_PARALLELISM = 1
HASH_LENGTH = 32
SALT_LENGTH = 16


class Argon2idHasher:
    """Hash and verify passwords with Argon2id."""

    def __init__(
        self,
        memory_cost_kib: int = DEFAULT_MEMORY_COST_KIB,
        time_cost: int = DEFAULT_TIME_COST,
        parallelism: int = DEFAULT_PARALLELISM,
    ) -> None:
        self._hasher = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost_kib,
            parallelism=parallelism,
            hash_len=HASH_LENGTH,
            salt_len=SALT_LENGTH,
        )

    def hash(self, password: str) -> str:
        """Return a salted Argon2id encoding of the password."""
        return self._hasher.hash(password)

    def verify(self, password: str, encoded_hash: str) -> bool:
        """Say whether the password matches the encoding, never raising on bad input."""
        try:
            return self._hasher.verify(encoded_hash, password)
        except (VerificationError, InvalidHashError):
            return False

    def needs_rehash(self, encoded_hash: str) -> bool:
        """Say whether the encoding uses older or unreadable parameters."""
        try:
            return self._hasher.check_needs_rehash(encoded_hash)
        except InvalidHashError:
            return True
