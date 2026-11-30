"""Read-only inspection of explicitly supplied public certificates and SSH keys."""
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448


def key_type(key):
    if isinstance(key, rsa.RSAPublicKey): return f'RSA-{key.key_size}'
    if isinstance(key, ec.EllipticCurvePublicKey): return f'EC-{key.curve.name}'
    if isinstance(key, ed25519.Ed25519PublicKey): return 'Ed25519'
    if isinstance(key, ed448.Ed448PublicKey): return 'Ed448'
    return 'other/unknown'


def cert_inventory(pem):
    certs = x509.load_pem_x509_certificates(pem)
    # RSA signatures have the PKCS#1 OID arc, except non-signature OIDs;
    # OIW sha1WithRSA is also recognized via the explicit OID.
    rows = []
    for cert in certs:
        oid = cert.signature_algorithm_oid.dotted_string
        public = key_type(cert.public_key())
        signature_rsa = oid.startswith('1.2.840.113549.1.1.') or oid == '1.3.14.3.2.29'
        known_ecc_sig = oid.startswith('1.2.840.10045.4.') or oid in ('1.3.101.112','1.3.101.113')
        status = ('rsa-dependency' if public.startswith('RSA') or signature_rsa else
                  'ecc-component' if public.startswith(('EC-', 'Ed')) and known_ecc_sig else 'review')
        rows.append({'subject':cert.subject.rfc4514_string(), 'issuer':cert.issuer.rfc4514_string(),
                     'public_key':public,'signature_oid':oid,'status':status})
    return {'certificates':rows, 'scope':'supplied certificates only; no path building or trust validation; include root explicitly'}


def ssh_inventory(data):
    key = serialization.load_ssh_public_key(data.strip())
    kind = key_type(key)
    return {'public_key':kind, 'status':'review' if kind != 'Ed25519' else 'classical-target-match',
            'scope':'one supplied public key; not server configuration or trust verification'}
