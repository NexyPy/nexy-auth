"""Argon2id hashing accepts only the password that produced the hash."""

from nexy_auth.password import Argon2idHasher

PASSWORD = "correct horse battery staple"


def test_hash_returns_an_argon2id_encoding() -> None:
    encoded = Argon2idHasher().hash(PASSWORD)

    assert encoded.startswith("$argon2id$")


def test_verify_accepts_the_original_password() -> None:
    hasher = Argon2idHasher()
    encoded = hasher.hash(PASSWORD)

    assert hasher.verify(PASSWORD, encoded) is True


def test_verify_refuses_another_password() -> None:
    hasher = Argon2idHasher()
    encoded = hasher.hash(PASSWORD)

    assert hasher.verify("another password", encoded) is False


def test_verify_refuses_a_malformed_hash() -> None:
    assert Argon2idHasher().verify(PASSWORD, "not-a-hash") is False


def test_needs_rehash_is_false_for_the_current_parameters() -> None:
    hasher = Argon2idHasher()
    encoded = hasher.hash(PASSWORD)

    assert hasher.needs_rehash(encoded) is False


def test_needs_rehash_is_true_for_a_weaker_hash() -> None:
    weak = Argon2idHasher(memory_cost_kib=8192, time_cost=1).hash(PASSWORD)

    assert Argon2idHasher().needs_rehash(weak) is True


def test_needs_rehash_is_true_for_a_malformed_hash() -> None:
    assert Argon2idHasher().needs_rehash("not-a-hash") is True
