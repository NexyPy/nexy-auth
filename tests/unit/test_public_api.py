"""The package exposes every name it documents as public."""

import nexy_auth


def test_public_names_are_exported() -> None:
    for name in nexy_auth.__all__:
        assert getattr(nexy_auth, name) is not None
