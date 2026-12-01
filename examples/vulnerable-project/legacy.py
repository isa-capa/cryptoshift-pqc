"""Intentionally insecure, synthetic input for static analysis."""
import jwt
from Crypto.Cipher import AES
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def legacy_patterns(token, claims, payload, session_key):
    short_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signature = signer.sign(payload, padding.PKCS1v15(), hashes.MD5())
    wrapped = short_key.public_key().encrypt(session_key, padding.PKCS1v15())
    signed = jwt.encode(claims, signer, algorithm="RS256")
    unverified = jwt.decode(token, options={"verify_signature": False})
    cipher = AES.new(session_key, AES.MODE_ECB)
    return signature, wrapped, signed, unverified, cipher
