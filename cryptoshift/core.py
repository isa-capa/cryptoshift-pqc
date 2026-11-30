"""In-memory rotation of synthetic credentials and encrypted records."""
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import os
import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ISSUER = 'https://issuer.example.invalid'
AUDIENCE = 'cryptoshift-demo'

@dataclass(frozen=True)
class TrustEntry:
    public: object
    algorithm: str


def kid(public):
    return sha256(public.public_bytes(serialization.Encoding.DER,
                                     serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def issue(private, algorithm):
    now = datetime.now(timezone.utc)
    return jwt.encode({'iss': ISSUER, 'aud': AUDIENCE, 'sub': 'synthetic-user',
                       'iat': now, 'nbf': now, 'exp': now + timedelta(minutes=5)},
                      private, algorithm=algorithm, headers={'kid': kid(private.public_key()), 'typ': 'JWT'})


def verify(token, trusted, allowed):
    """Select a locally trusted key; never fetch a key or allow alg from token."""
    header = jwt.get_unverified_header(token)
    ident = header.get('kid')
    if not isinstance(ident, str) or header.get('typ') != 'JWT':
        raise jwt.InvalidTokenError('invalid header')
    if any(field in header for field in ('jku', 'jwk', 'x5u', 'x5c', 'crit')):
        raise jwt.InvalidTokenError('unsupported header')
    entry = trusted.get(ident)
    if (entry is None or entry.algorithm not in allowed or
            header.get('alg') != entry.algorithm):
        raise jwt.InvalidTokenError('key or algorithm rejected by local policy')
    return jwt.decode(token, entry.public, algorithms=[entry.algorithm],
                      issuer=ISSUER, audience=AUDIENCE,
                      options={'require': ['iss','aud','sub','iat','nbf','exp'], 'strict_aud': True})


def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def seal(key, plaintext, context):
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, context)


def open_record(key, record, context):
    nonce, ciphertext = record
    return AESGCM(key).decrypt(nonce, ciphertext, context)


def rotation_demo():
    legacy = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    modern = ed25519.Ed25519PrivateKey.generate()
    old_id, new_id = kid(legacy.public_key()), kid(modern.public_key())
    old = TrustEntry(legacy.public_key(), 'PS256')
    new = TrustEntry(modern.public_key(), 'EdDSA')
    old_token, new_token = issue(legacy, 'PS256'), issue(modern, 'EdDSA')
    # Compatibility phase is only appropriate when compromise is not suspected.
    verify(old_token, {old_id: old, new_id: new}, {'PS256', 'EdDSA'})
    verify(new_token, {old_id: old, new_id: new}, {'PS256', 'EdDSA'})
    strict = {new_id: new}
    verify(new_token, strict, {'EdDSA'})
    try:
        verify(old_token, strict, {'EdDSA'})
    except jwt.InvalidTokenError:
        retired_rejected = True
    else:
        raise RuntimeError('retired token accepted')
    # Simulate a legacy RSA-wrapped data key, not a historical attacker capture.
    old_dek = AESGCM.generate_key(bit_length=256)
    wrapped = legacy.public_key().encrypt(old_dek, oaep())
    data = b'synthetic confidential record'
    old_record = seal(old_dek, data, b'cryptoshift:record:v1')
    recovered = open_record(legacy.decrypt(wrapped, oaep()), old_record, b'cryptoshift:record:v1')
    new_dek = AESGCM.generate_key(bit_length=256)
    new_record = seal(new_dek, recovered, b'cryptoshift:record:v2')
    if open_record(new_dek, new_record, b'cryptoshift:record:v2') != data:
        raise RuntimeError('record migration failed')
    return {'legacy': 'RSA-2048 / PS256', 'replacement': 'Ed25519 / EdDSA',
            'compatibility_phase': 'passed', 'strict_phase': 'passed',
            'retired_token_rejected': retired_rejected,
            'record_reencrypted_with_fresh_aes256_key': True,
            'legacy_ciphertext_still_potentially_exposed': True,
            'new_key_storage': 'in memory only; production requires KMS/HSM',
            'post_quantum_authentication': False}
