"""Read-only inspection of explicitly supplied public certificates and SSH keys."""
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from datetime import datetime, timezone
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa, x25519


def key_type(key):
    if isinstance(key, rsa.RSAPublicKey): return f'RSA-{key.key_size}'
    if isinstance(key, ec.EllipticCurvePublicKey): return f'EC-{key.curve.name}'
    if isinstance(key, ed25519.Ed25519PublicKey): return 'Ed25519'
    if isinstance(key, ed448.Ed448PublicKey): return 'Ed448'
    if isinstance(key, dsa.DSAPublicKey): return 'DSA'
    if isinstance(key, x25519.X25519PublicKey): return 'X25519'
    return 'other/unknown'


def certificate_details(cert):
    """Describe one supplied certificate, independently classifying its key and signature."""
    from cryptography.x509.oid import SignatureAlgorithmOID as Sig
    oid = cert.signature_algorithm_oid
    rsa_oids = {value for name, value in vars(Sig).items() if name.startswith("RSA_")
                or name == "RSASSA_PSS" or name == "_RSA_WITH_SHA1"}
    ec_oids = {value for name, value in vars(Sig).items() if name.startswith("ECDSA_")}
    family = ("RSA" if oid in rsa_oids or oid.dotted_string == "1.3.14.3.2.29" else
              "ECDSA" if oid in ec_oids else
              "Ed25519" if oid == Sig.ED25519 else "Ed448" if oid == Sig.ED448 else "unknown")
    key = cert.public_key()
    public = key_type(key)
    try:
        ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        ca = None
    now = datetime.now(timezone.utc)
    try:
        digest = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        digest = None
    return {"public_key": public, "key_size": public_key_bits(key), "signature_oid": oid.dotted_string,
            "signature_algorithm": family, "signature_hash": digest.name if digest else None,
            "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
            "ca": ca, "validity": "expired" if cert.not_valid_after_utc < now else
            "not-yet-valid" if cert.not_valid_before_utc > now else "within validity period",
            "status": "rsa-dependency" if public.startswith("RSA") or family == "RSA" else
            "ecc-component" if public.startswith(("EC-", "Ed")) and family in ("ECDSA", "Ed25519", "Ed448")
            else "review"}


def public_key_bits(key):
    return getattr(key, "key_size", {"Ed25519": 256, "Ed448": 456, "X25519": 256}.get(key_type(key)))


def cert_inventory(pem):
    certs = (x509.load_pem_x509_certificates(pem) if b"-----BEGIN CERTIFICATE-----" in pem
             else [x509.load_der_x509_certificate(pem)])
    rows = [dict(certificate_details(cert), subject=cert.subject.rfc4514_string(),
                 issuer=cert.issuer.rfc4514_string()) for cert in certs]
    return {'certificates':rows, 'scope':'supplied certificates only; no path building or trust validation; include root explicitly'}


def ssh_inventory(data):
    key = serialization.load_ssh_public_key(data.strip())
    kind = key_type(key)
    return {'public_key':kind, 'key_size':public_key_bits(key), 'status':'review' if kind != 'Ed25519' else 'classical-target-match',
            'scope':'one supplied public key; not server configuration or trust verification'}
