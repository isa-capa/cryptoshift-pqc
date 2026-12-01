from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from cryptoshift.scanner.engine import scan
from cryptoshift.scanner.models import Options
from cryptoshift.scanner.rules import CATALOG

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def analyze(tmp_path, name, content, profile="baseline"):
    path = tmp_path / name
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    result = scan(tmp_path, Options(profile=profile))
    assert not result.errors, result.diagnostics
    return result.findings


def test_fixture_profiles():
    project = EXAMPLES / "vulnerable-project"
    baseline = scan(project)
    emergency = scan(project, Options(profile="rsa-emergency"))
    assert not baseline.errors and not emergency.errors
    by_fp = {f.fingerprint: f for f in emergency.findings}
    assert set(by_fp) == {f.fingerprint for f in baseline.findings}
    for f in baseline.findings:
        if f.rule_id == "CS-004" and f.key_size == 2048:
            assert f.severity == "LOW" and by_fp[f.fingerprint].severity == "HIGH"
    assert {"CS-001", "CS-002", "CS-003", "CS-004", "CS-005", "CS-006", "CS-010",
            "CS-012", "CS-015", "CS-017", "CS-018", "CS-019", "CS-020", "CS-022"} <= {f.rule_id for f in baseline.findings}
    modern = scan(EXAMPLES / "modern-project", Options(profile="pqc-readiness"))
    assert not modern.errors
    statuses = {f.algorithm: f.quantum_status for f in modern.findings}
    assert statuses["Ed25519"] == statuses["ECDSA"] == "classical-public-key"
    assert statuses["ML-DSA-65"] == "standardized-pqc" and statuses["X25519MLKEM768"] == "hybrid"
    assert all(f.severity not in {"CRITICAL", "HIGH"} for f in modern.findings)
    assert set(CATALOG) >= {f.rule_id for f in modern.findings}


@pytest.mark.parametrize("bits", [1024, 2048, 3072, 4096])
def test_alias_and_local_key_type(tmp_path, bits):
    findings = analyze(tmp_path, "input.py", f"""
from Crypto.PublicKey import RSA as R
from cryptography.hazmat.primitives.asymmetric import padding
k = R.generate({bits})
k.publickey().verify(payload, proof)
scheme = padding.PSS()
k = application_key()
k.sign(payload)
""")
    assert [(f.rule_id, f.key_size) for f in findings] == [
        ("CS-001", None), ("CS-002", bits), ("CS-004", bits), ("CS-004", None)]
    assert findings[1].severity == ("HIGH" if bits < 2048 else "LOW")
    assert findings[0].detection_type == "declaration"


@pytest.mark.parametrize("alg", [p + n for p in ("RS", "PS", "ES", "HS") for n in ("256", "384", "512")]
                         + ["EdDSA", "Ed25519", "Ed448", "none"])
def test_jwt_algorithms(tmp_path, alg):
    findings = analyze(tmp_path, "jwt.py", f"import jwt as j\nj.decode(t, key, algorithms=['{alg}'])")
    assert len(findings) == 1 and findings[0].algorithm == alg
    assert findings[0].severity == ("HIGH" if alg == "none" else "INFO")


def test_jwt_controls(tmp_path):
    findings = analyze(tmp_path, "auth.py", """
import jwt
header = jwt.get_unverified_header(token)
chosen = header.get('alg')
jwt.decode(token, key, algorithms=[chosen])
jwt.decode(token, key, algorithms=['HS256','RS256'])
jwt.decode(token, key, algorithms=local_policy)
jwt.decode(token, key, options={'verify_exp': False, 'verify_signature': False})
""")
    assert {f.line for f in findings if f.rule_id == "CS-008"} == {5, 6}
    assert {f.line for f in findings if f.rule_id == "CS-007" and f.confidence == "LOW"} == {7, 8}
    assert any(f.rule_id == "CS-006" and f.severity == "CRITICAL" for f in findings)
    assert any(f.rule_id == "CS-009" for f in findings)


def test_key_material_and_modes(tmp_path):
    findings = analyze(tmp_path, "crypto.py", """
from Crypto.Cipher import AES, DES3, ARC4
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hashlib import md5
key = b'synthetic-bytes!'
iv = b'fixed nonce'
AES.new(key, AES.MODE_CBC, iv=iv)
a = AESGCM(key)
a.encrypt(iv, payload, aad)
AES.new(managed, AES.MODE_ECB)
DES3.new(managed)
ARC4.new(managed)
md5(payload, usedforsecurity=False)
""")
    assert sum(f.rule_id == "CS-013" for f in findings) == 2
    assert sum(f.rule_id == "CS-014" for f in findings) == 2
    assert {(f.algorithm, f.severity) for f in findings} >= {
        ("AES-ECB", "HIGH"), ("3DES", "HIGH"), ("RC4", "HIGH"), ("MD5", "INFO")}


@pytest.mark.parametrize(("name", "content", "expected"), [
    ("main.js", """crypto.generateKeyPairSync('rsa', {modulusLength: 3072});\njwt.verify(t,k,{algorithms:['HS256'],ignoreExpiration:true});""", {"RSA", "HS256", "JWT"}),
    ("X.java", 'Cipher.getInstance("AES/ECB/PKCS5Padding");\nSignature.getInstance("MD5withRSA");', {"AES-ECB", "MD5", "RSA"}),
    ("a.go", 'import "crypto/rsa"\nrsa.GenerateKey(rand.Reader, 2048)\nrsa.VerifyPSS(pub,h,d,s,o)', {"RSA", "RSA-PSS"}),
    ("a.cs", "RSA.Create(4096);\nRSAEncryptionPadding.OaepSHA256;", {"RSA", "RSA-OAEP"}),
    ("a.c", "RSA_generate_key_ex(key, 2048,e,cb);\nEVP_md5();", {"RSA", "MD5"}),
    ("a.rs", "RsaPrivateKey::new(rng, 2048)", {"RSA"}),
    ("a.php", "openssl_pkey_new(['private_key_type'=>OPENSSL_KEYTYPE_RSA]);", {"RSA"}),
    ("Dockerfile", "RUN openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072", {"RSA"}),
    ("a.ps1", "openssl genpkey -algorithm ML-DSA-44", {"ML-DSA-44"}),
    ("a.ts", """crypto.createVerify('RSA-SHA256')""", {"RSA"}),
    ("a.cpp", "EVP_sha1();", {"SHA-1"}),
])
def test_representative_languages(tmp_path, name, content, expected):
    findings = analyze(tmp_path, name, content)
    assert {f.algorithm for f in findings} == expected


def test_ssh_and_tls_semantics(tmp_path):
    findings = analyze(tmp_path, "sshd_config", """
HostKeyAlgorithms -ssh-rsa,rsa-sha2-512
PubkeyAcceptedAlgorithms +rsa-sha2-256,ssh-ed25519
HostKey /etc/ssh/ssh_host_rsa_key
HostKeyAlgorithms ^ssh-dss
HostKeyAlgorithms -*rsa*
""", "rsa-emergency")
    assert any(f.algorithm == "RSA-SHA1" and f.severity == "INFO" for f in findings)
    assert any(f.algorithm == "RSA-SHA256" and f.cryptographic_purpose == "user authentication" for f in findings)
    assert any(f.detection_type == "unknown configuration" for f in findings)
    findings = analyze(tmp_path, "httpd.conf", """
SSLProtocol -TLSv1 +TLSv1.2 +TLSv1.3
SSLCipherSuite !kRSA:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384
""")
    tls = [f for f in findings if f.category == "TLS"]
    assert all(f.severity == "INFO" for f in tls)
    assert {f.algorithm for f in tls} == {"TLS 1.0", "TLS 1.2", "TLS 1.3", "RSA", "ECDSA"}
    assert [f.detection_type for f in tls if f.cryptographic_purpose == "key transport"] == ["disabled configuration"]


@pytest.mark.parametrize(("name", "content", "expected"), [
    ("requirements-dev.txt", "PyJWT[crypto]>=2 # test\nrequests\n", "pyjwt"),
    ("pyproject.toml", '[project.optional-dependencies]\npqc=["liboqs-python>=0"]\n', "liboqs-python"),
    ("package.json", '{"name":"node-rsa","devDependencies":{"jose":"*"}}', "jose"),
    ("go.mod", "require (\n github.com/golang-jwt/jwt/v5 v5.0.0\n)\n", "github.com/golang-jwt/jwt"),
    ("Cargo.toml", '[dependencies]\nalias={package="rsa", version="*"}', "rsa"),
    ("pom.xml", '<project xmlns="urn:x"><dependency><artifactId>bcprov-jdk18on</artifactId><groupId>org.bouncycastle</groupId></dependency></project>', "org.bouncycastle"),
    ("build.gradle.kts", 'implementation("com.auth0:java-jwt:4.0")', "com.auth0"),
    ("test.csproj", '<Project><PackageReference Include="BouncyCastle.Cryptography"/></Project>', "bouncycastle.cryptography"),
    ("packages.config", '<packages><package id="Sodium.Core" /></packages>', "sodium.core"),
])
def test_manifest_classification(tmp_path, name, content, expected):
    findings = analyze(tmp_path, name, content, "rsa-emergency")
    assert [(f.algorithm, f.severity, f.quantum_status, f.detection_type) for f in findings] == [
        (expected, "INFO", "unknown", "declaration")]


def test_false_positives(tmp_path):
    (tmp_path / "notes.md").write_text('Use rsa.GenerateKey to demonstrate removal.')
    (tmp_path / "sample.js").write_text('/*\ncrypto.generateKeyPairSync("rsa")\n*/\n'
        """const help = "jwt.verify(t,key)"; // RSA.Create(2048)\n""")
    findings = analyze(tmp_path, "negative.py", '''
"""jwt.decode(t, options={'verify_signature': False})"""
# rsa.generate_private_key(key_size=1024)
assert selected_algorithm != "RSA"
unrelated_RSA_count = "RS256"
''')
    assert findings == []


@pytest.mark.parametrize("rsa_subject", [True, False])
@pytest.mark.parametrize("rsa_issuer", [True, False])
def test_certificate_combinations(tmp_path, rsa_subject, rsa_issuer):
    r = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    e = ec.generate_private_key(ec.SECP256R1())
    subject, issuer = (r if rsa_subject else e), (r if rsa_issuer else e)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "private-internal-name")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(subject.public_key())
            .serial_number(5).not_valid_before(now-timedelta(days=2)).not_valid_after(now-timedelta(days=1))
            .sign(issuer, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (tmp_path / "bundle.pem").write_bytes(pem + pem)
    findings = analyze(tmp_path, "x.der", cert.public_bytes(serialization.Encoding.DER))
    assert len(findings) == 4  # repeated certificate deduplicated within one artifact
    for f in findings:
        assert f.line is None and "private-internal-name" not in str(f)
        if f.rule_id == "CS-019":
            assert f.algorithm.startswith("RSA") == rsa_subject and "expired" in f.evidence
        else:
            assert f.algorithm == ("RSA" if rsa_issuer else "ECDSA")


def test_public_keys_and_authorized_options(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate().public_key()
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    for i, enc in enumerate((serialization.Encoding.DER, serialization.Encoding.PEM)):
        (tmp_path / f"key{i}.pub").write_bytes(key.public_bytes(enc, serialization.PublicFormat.SubjectPublicKeyInfo))
    data = b"\n".join(b'command="echo fake ssh-rsa",no-pty ' + pub.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b" owner's workstation"
        for pub in (rsa_key, key))
    findings = analyze(tmp_path, "authorized_keys", data)
    assert len(findings) == 4
    ssh = [f for f in findings if f.rule_id == "CS-016"]
    assert [f.line for f in ssh] == [1, 2] and ssh[0].severity == "INFO"
    assert "SHA1" not in ssh[0].algorithm


def test_pqc_and_classical_families(tmp_path):
    algs = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65",
            "ML-DSA-87", "SLH-DSA", "CRYSTALS-Kyber", "CRYSTALS-Dilithium", "X25519"]
    import json
    rows = analyze(tmp_path, "settings.json", json.dumps({"algorithm": algs}))
    assert [(f.algorithm, f.quantum_status) for f in rows] == sorted(
        (a, "historical-pqc" if a.startswith("CRYSTALS") else "classical-public-key" if a == "X25519"
         else "standardized-pqc") for a in algs)


def test_structured_configuration_contexts(tmp_path):
    import json
    (tmp_path / "config.json").write_text(json.dumps([{"settings": [
        {"algorithm": ["none", {"kem": "Kyber768"}]}, {"cipher": "DES"},
        {"jwt_alg": "none"}, {"algorithm": "SLH-DSA-SHA2-128s"}, {"jwt_alg": "HS384"},
        {"unrelated": "quoted \"algorithm\" and a backslash \\"}, 42]}]))
    (tmp_path / "openssl.cnf").write_text("MinProtocol=TLSv1.1\nMaxProtocol=TLSv1.2\nCipherString=kRSA:!aRSA:DEFAULT\n")
    findings = analyze(tmp_path, "config.xml", """
<configuration><!-- <jwt_algorithm>RS256</jwt_algorithm> -->
<entry key="signature_algorithm" value="ML-DSA-87"/><protocols>TLSv1.3</protocols>
<server minVersion="TLSv1.2"/></configuration>""")
    observed = {(f.algorithm, f.detection_type) for f in findings}
    assert {("CRYSTALS-Kyber", "configuration"), ("TLS 1.2", "version bound"),
            ("RSA", "disabled configuration"), ("none", "enabled configuration"),
            ("SLH-DSA", "configuration"), ("DES", "enabled configuration")} <= observed
    assert sum(f.algorithm == "none" for f in findings) == 1
    assert all(f.algorithm != "RS256" for f in findings)


def test_python_scopes_padding_and_tls(tmp_path):
    rows = analyze(tmp_path, "calls.py", """
import jwt
import ssl
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Signature import pss
from cryptography.hazmat.primitives.asymmetric import padding, ed25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
key = ed25519.Ed25519PrivateKey.generate()
clear = PKCS1_OAEP.new(key)
sig = pss.new(key)
select = padding.PKCS1v15()
Cipher(algorithms.AES(managed), modes.ECB())
Cipher(algorithms.AES(managed), modes.CBC(iv))
AES.new(managed, AES.MODE_CBC, iv=random_nonce())
ctx.minimum_version = ssl.TLSVersion.TLSv1_1
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
other.maximum_version = unrelated()
if enabled:
    chosen = jwt.get_unverified_header(t)['alg']
    jwt.decode(t,k,algorithms=[chosen])
try:
    pass
except Exception:
    jwt.decode(t,k)
def consumer(jwt):
    return jwt.decode(t,k)
""")
    assert {f.algorithm for f in rows} >= {"RSA-PKCS1v15", "RSA-PKCS1_OAEP", "RSA-pss",
                                           "TLS 1.1", "TLS 1.3", "AES-ECB", "Ed25519"}
    assert sum(f.rule_id == "CS-007" for f in rows) == 1
    assert sum(f.rule_id == "CS-008" for f in rows) == 1
    assert not any(f.rule_id == "CS-014" for f in rows)


def test_bounded_api_patterns(tmp_path):
    rows = analyze(tmp_path, "example.js", """
const quoted = "RSA.Create(1024)";
/* note */ const c = createCipheriv('aes-256-gcm',k,n);
const tls = {minVersion:'TLSv1.3', ciphers:'ECDHE-RSA-AES128-GCM-SHA256'};
const fake = "minVersion: 'TLSv1.1'";
jwt.verify(t,k,{algorithms:['HS256','RS256']});
jwt.verify(t,k,{algorithms:[jwt.decode(t,{complete:true}).header.alg]});
jwt.verify(t,k);
jwt.decode(t);
""")
    assert {f.algorithm for f in rows} >= {"AES-256-GCM", "TLS 1.3", "RSA"}
    assert sum(f.rule_id == "CS-008" for f in rows) == 2
    assert all(f.algorithm != "TLS 1.1" and f.rule_id != "CS-002" for f in rows)
    (tmp_path / "example.js").unlink()
    rows = analyze(tmp_path, "Legacy.java", '''
Cipher.getInstance("DESede/CBC/PKCS5Padding");
KeyPairGenerator.getInstance("DSA");
''')
    assert {f.algorithm for f in rows} == {"3DES", "DSA"}


def test_partial_manifests_and_opaque_artifacts(tmp_path):
    (tmp_path / "a.pfx").write_bytes(b"opaque")
    (tmp_path / "go.mod").write_text("require golang.org/x/crypto v0.0.0\nreplace local => ./elsewhere\n")
    (tmp_path / "pom.xml").write_text("<project><dependency><groupId>unrelated</groupId></dependency></project>")
    (tmp_path / "build.gradle").write_text("// implementation('org.bouncycastle:p:x')\n")
    (tmp_path / "pyproject.toml").write_text('[tool.poetry.dependencies]\nPyJWT = "*"\n')
    rows = analyze(tmp_path, "packages.config", "<packages><package /><package id='unrelated'/></packages>")
    assert {f.algorithm for f in rows} == {"golang.org/x/crypto", "pyjwt", "unknown"}


def test_only_effective_literal_bypass_is_confirmed(tmp_path):
    rows = analyze(tmp_path, "auth.py", """
import jwt
jwt.decode(t, k, algorithms=['HS256'], options={'verify_signature':False, **policy})
jwt.decode(t, k, algorithms=['HS256'], options={'verify_signature':False, 'verify_signature':True})
jwt.decode(t, k, algorithms=['HS256'], options={**policy, 'verify_signature':False})
""")
    assert [f.line for f in rows if f.rule_id == "CS-006"] == [5]


def test_javascript_option_boundaries(tmp_path):
    rows = analyze(tmp_path, "calls.js", """
jwt.verify("ignoreExpiration: true", key) && jwt.verify(t,key,{algorithms:['HS256']});
jwt.verify("algorithms: ['RS256']", key);
""")
    assert [(f.rule_id, f.line) for f in rows] == [("CS-005", 2), ("CS-007", 2), ("CS-007", 3)]


def test_unicode_ast_locations_and_cr_line_endings(tmp_path):
    line = "é = 'λ'; jwt.encode(claims,k,algorithm='RS256'); jwt.encode(claims,k,algorithm='RS256')"
    rows = analyze(tmp_path, "unicode.py", ("import jwt\r" + line).encode())
    assert [(f.line, f.column) for f in rows] == [(2, line.index("jwt") + 1), (2, line.rindex("jwt") + 1)]
