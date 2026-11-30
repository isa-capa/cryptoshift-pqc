import shutil
import subprocess
import pytest
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.x509.oid import NameOID
from datetime import datetime, timezone, timedelta
from cryptoshift.core import rotation_demo, issue, verify, kid, TrustEntry, seal, open_record, ISSUER, AUDIENCE
from cryptoshift.policy import audit
from cryptoshift.inspect import cert_inventory, ssh_inventory
from cryptoshift.tls import tls_demo, signature_demo


def test_rotation():
    assert rotation_demo()['retired_token_rejected']


def test_unknown_inventory():
    assert all(x['status'] == 'unknown' for x in audit({})['findings'])


def test_inventory_not_attestation():
    assert audit({'ssh_user':'ed25519'})['findings'][0]['status'] == 'declared-match'


def test_jwt_policy():
    key = ed25519.Ed25519PrivateKey.generate()
    trust = {kid(key.public_key()):TrustEntry(key.public_key(),'EdDSA')}
    token = issue(key,'EdDSA')
    assert verify(token,trust,{'EdDSA'})['sub'] == 'synthetic-user'
    with pytest.raises(jwt.InvalidTokenError): verify(token,trust,{'PS256'})
    with pytest.raises(jwt.InvalidTokenError): verify(token,{}, {'EdDSA'})
    forged = jwt.encode({'sub':'fake'}, key='',algorithm='none',headers={'kid':kid(key.public_key())})
    with pytest.raises(jwt.InvalidTokenError): verify(forged,trust,{'EdDSA'})
    a,b,c=token.split('.')
    altered = a+'.'+b+'.'+('A' if c[0]!='A' else 'B')+c[1:]
    with pytest.raises(jwt.InvalidTokenError): verify(altered,trust,{'EdDSA'})

@pytest.mark.parametrize('change', [{'iss':'wrong'}, {'aud':'wrong'}, {'exp':0}, {'nbf':4102444800}])
def test_jwt_claims(change):
    key = ed25519.Ed25519PrivateKey.generate()
    ident=kid(key.public_key())
    now=datetime.now(timezone.utc)
    claims={'iss':ISSUER,'aud':AUDIENCE,'sub':'synthetic','iat':now,'nbf':now,'exp':now+timedelta(minutes=1)}
    claims.update(change)
    token=jwt.encode(claims,key,algorithm='EdDSA',headers={'kid':ident})
    with pytest.raises(jwt.InvalidTokenError): verify(token,{ident:TrustEntry(key.public_key(),'EdDSA')},{'EdDSA'})


def test_aead_tampering():
    key=AESGCM.generate_key(bit_length=256)
    nonce, ct=seal(key,b'demo',b'v1')
    with pytest.raises(InvalidTag): open_record(key,(nonce,ct[:-1]+bytes([ct[-1]^1])),b'v1')
    with pytest.raises(InvalidTag): open_record(key,(nonce,ct),b'v2')
    with pytest.raises(InvalidTag): open_record(AESGCM.generate_key(bit_length=256),(nonce,ct),b'v1')


def test_ssh_keys():
    for key, expected in [(rsa.generate_private_key(public_exponent=65537,key_size=2048),'review'),(ed25519.Ed25519PrivateKey.generate(),'classical-target-match')]:
        pem=key.public_key().public_bytes(serialization.Encoding.OpenSSH,serialization.PublicFormat.OpenSSH)
        assert ssh_inventory(pem)['status']==expected


def test_ecc_leaf_signed_by_rsa():
    ca=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    leaf=ec.generate_private_key(ec.SECP256R1())
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'leaf')]))
          .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'RSA CA')]))
          .public_key(leaf.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now).not_valid_after(now+timedelta(days=1)).sign(ca,hashes.SHA256()))
    assert cert_inventory(cert.public_bytes(serialization.Encoding.PEM))['certificates'][0]['status']=='rsa-dependency'


def has_hybrid():
    if not shutil.which('openssl'): return False
    p=subprocess.run(['openssl','list','-tls1_3','-tls-groups'],capture_output=True,text=True)
    return p.returncode==0 and 'X25519MLKEM768' in p.stdout

@pytest.mark.skipif(not has_hybrid(),reason='OpenSSL hybrid group not available')
def test_hybrid_tls():
    result=tls_demo()
    assert result['group']=='X25519MLKEM768'
    assert all(c['status']=='ecc-component' for c in result['chain_inventory']['certificates'])

@pytest.mark.skipif(not has_hybrid(),reason='OpenSSL 3.5+ backend required')
def test_pq_signature():
    assert signature_demo()['tampered_manifest_rejected']
