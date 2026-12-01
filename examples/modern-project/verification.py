"""Inert example. The caller provisions its trusted issuer key independently."""
import jwt


def verify(token, trusted_key):
    # RSA in migration commentary must not create an algorithm finding.
    return jwt.decode(token, trusted_key, algorithms=["EdDSA"], audience="example",
                      issuer="https://issuer.example.invalid", options={"require": ["exp"]})


def unrelated(rsa_archive_count):
    assert rsa_archive_count != "RSA"
