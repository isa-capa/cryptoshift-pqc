"""Reviewer-labeled observations, kept separate from the implementation fixtures."""
from dataclasses import dataclass
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from cryptoshift.scanner.engine import scan
from cryptoshift.scanner.models import Options
from cryptoshift.scanner.reporting import render
from cryptoshift.scanner.rules import CATALOG
from cryptoshift.scanner.safeio import Directory, directory_at, local_path, write_report


@dataclass(frozen=True)
class Case:
    name: str
    file: str
    source: str
    code: str
    expected: bool
    algorithm: str = ""
    severity: str = ""


CASES = (
    Case("aliased generator", "key.py", "from Crypto.PublicKey.RSA import generate as g\ng(\n  3072\n)", "002", True, "RSA", "LOW"),
    Case("similar import name", "key.py", "import cryptography.hazmat.primitives.asymmetric.rsa_helpers", "001", False),
    Case("relative JWT module", "auth.py", "from .jwt import decode as d\nd(t,options={'verify_signature':False})", "006", False),
    Case("destructured shadow", "auth.py", "import jwt\njwt, key = components\njwt.decode(t,options={'verify_signature':False})", "006", False),
    Case("loop shadow", "auth.py", "import jwt\nfor jwt in handlers:\n jwt.decode(t,options={'verify_signature':False})", "006", False),
    Case("aliased JWT operation", "auth.py", "from jwt import decode as check\ncheck(t, options = {\n 'verify_exp':False})", "009", True),
    Case("ambiguous allowlist", "auth.py", "import jwt\njwt.decode(t,k,algorithms=provider())", "007", True),
    Case("ambiguous algorithm", "auth.py", "import jwt\njwt.encode(claims,k,algorithm=prefix+strength)", "005", False),
    Case("deprecated signature", "Signer.java", 'Signature.getInstance("MD5withRSA");', "004", True, "RSA"),
    Case("unrelated variable", "codes.js", 'let RSA_codes = ["RS256"];', "005", False),
    Case("migration notes", "README.md", 'Replace RSA.Create(1024) with managed keys.', "002", False),
    Case("negative assertion", "migration.py", 'assert name != "RSA"', "002", False),
    Case("template documentation", "manual.js", "const guide = \x60before\nRSA.Create(1024)\nafter\x60;", "002", False),
    Case("comment", "manual.java", '/* Signature.getInstance("SHA256withRSA"); */', "004", False),
    Case("real Node expiration option", "auth.ts", "jwt.verify(t,k,{\n algorithms:['PS384'],\n ignoreExpiration:true\n});", "009", True),
    Case("payload claim", "issue.js", "jwt.sign({algorithm:'none'}, k, {algorithm:'RS256'});", "005", False, "none"),
    Case("explicit signer option", "issue.js", "jwt.sign({algorithm:'none'}, k, {algorithm:'RS256'});", "005", True, "RS256"),
    Case("nested verifier field", "auth.js", "jwt.verify(t,k,{telemetry:{ignoreExpiration:true},algorithms:['ES256']});", "009", False),
    Case("later option wins", "auth.js", "jwt.verify(t,k,{ignoreExpiration:true,ignoreExpiration:false});", "009", False),
    Case("partial allowlist", "auth.js", "jwt.verify(t,k,{algorithms:['RS256', ...sitePolicy]});", "007", True),
    Case("RSA SHA2 prepend", "sshd_config", "HostKeyAlgorithms ^rsa-sha2-512", "015", True, "RSA-SHA512", "INFO"),
    Case("SSH SHA1 removal", "sshd_config", "PubkeyAcceptedAlgorithms -ssh-rsa", "015", False, "RSA-SHA1", "HIGH"),
    Case("TLS1.0 removal", "apache.conf", "SSLProtocol -TLSv1 +TLSv1.3", "017", False, "TLS 1.0", "HIGH"),
    Case("static suite", "nginx.conf", "ssl_ciphers TLS_RSA_WITH_AES_256_CBC_SHA;", "018", True, "RSA", "HIGH"),
    Case("static suite removed", "nginx.conf", "ssl_ciphers AES128-SHA:!kRSA;", "018", False, "RSA", "HIGH"),
    Case("static suite readded", "nginx.conf", "ssl_ciphers -kRSA:AES128-SHA;", "018", True, "RSA", "HIGH"),
    Case("ephemeral RSA authentication", "nginx.conf", "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;", "018", False, "RSA", "HIGH"),
    Case("declared library", "Cargo.toml", '[dependencies]\nrsa = "0.9"', "022", True, "rsa", "INFO"),
    Case("library only", "Cargo.toml", '[dependencies]\nrsa = "0.9"', "002", False),
    Case("hybrid group", "server.cnf", "Groups=X25519MLKEM768", "023", True, "X25519MLKEM768"),
    Case("standard variant", "crypto.json", '{"signature_algorithm":"SLH-DSA-SHAKE-256f"}', "023", True, "SLH-DSA"),
    Case("unrecognized variant", "crypto.json", '{"signature_algorithm":"SLH-DSA-internal-draft"}', "023", False, "SLH-DSA"),
)


def observation(root, case):
    (root / case.file).write_text(case.source, encoding="utf-8")
    result = scan(root)
    assert result.errors == 0
    return any(f.rule_id == "CS-" + case.code and (not case.algorithm or f.algorithm == case.algorithm)
               and (not case.severity or case.severity == f.severity) for f in result.findings)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_labeled_observation(tmp_path, case):
    assert observation(tmp_path, case) == case.expected


@pytest.mark.skipif(os.name != "nt", reason="Windows directory sharing semantics")
def test_guard_denies_ancestor_rename(tmp_path):
    parent = tmp_path / "parent"
    leaf = parent / "leaf"
    leaf.mkdir(parents=True)
    with directory_at(leaf):
        for path in (parent, leaf):
            with pytest.raises(PermissionError):
                path.rename(path.with_name("other"))
    parent.rename(tmp_path / "after-close")


@pytest.mark.skipif(os.name != "nt", reason="Windows path namespace")
def test_windows_nonlocal_paths_rejected_before_open(monkeypatch):
    def unexpected(*_args, **_kwargs):
        pytest.fail("attempted filesystem open")
    monkeypatch.setattr("cryptoshift.scanner.safeio.win_handle", unexpected)
    for sample in (r"\\example.invalid\share\x", r"\\?\C:\test", "C:relative",
                   r"C:\NUL", r"C:\report.json:stream"):
        with pytest.raises(ValueError):
            write_report(Path(sample), "label")


def test_only_unambiguous_paths_and_direct_children(tmp_path):
    with directory_at(tmp_path) as folder:
        for name in ("..", "../sibling", str(tmp_path / "absolute")):
            with pytest.raises(ValueError):
                folder.open_file(name)
            with pytest.raises(ValueError):
                with folder.child(name):
                    pytest.fail("invalid directory entry")
    with pytest.raises(ValueError):
        write_report(tmp_path / "missing" / ".." / "report.json", "label")
    assert not (tmp_path / "report.json").exists()
    assert local_path(Path("..") / "service") == Path.cwd().parent / "service"


def test_replaced_regular_file_is_incomplete(tmp_path, monkeypatch):
    target = tmp_path / "source.py"
    target.write_text("# first file")
    replacement = tmp_path / "replacement.txt"
    replacement.write_text("# second file")
    original = Directory.open_file
    swapped = []
    def replace(parent, name, **kw):
        if name == "source.py":
            os.replace(replacement, target)
            swapped.append(name)
        return original(parent, name, **kw)
    monkeypatch.setattr(Directory, "open_file", replace)
    result = scan(tmp_path)
    reason = "entry replaced" if swapped else "unreadable or changed"
    assert swapped or os.name == "nt"
    assert result.errors == 1 and result.skips[reason] == 1
    assert result.files_scanned == 0


def test_auxiliary_reads_consume_total_budget(tmp_path, monkeypatch):
    monkeypatch.setattr("cryptoshift.scanner.filesystem.TOTAL_BYTES", 15)
    (tmp_path / ".gitignore").write_bytes(b"# seven")
    (tmp_path / "a.py").write_bytes(b"# seven")
    (tmp_path / "b.py").write_bytes(b"# more")
    result = scan(tmp_path)
    assert result.files_scanned == 1 and result.errors == 1
    assert result.diagnostics[-1] == {"file": "b.py", "reason": "total byte limit", "material": True}


def test_depth_and_late_coverage_diagnostic(tmp_path):
    deep = tmp_path
    for _ in range(8):
        deep = deep / "child"
    deep.mkdir(parents=True)
    (deep / "case.py").touch()
    for i in range(205):
        (tmp_path / f"a-{i}.txt").touch()
    result = scan(tmp_path, Options(max_depth=3))
    assert result.errors == 1 and result.files_scanned == 0 and len(result.diagnostics) == 200
    run = json.loads(render(result, "sarif"))["runs"][0]
    invocation = run["invocations"][0]
    assert not invocation["executionSuccessful"]
    notice, = invocation["toolExecutionNotifications"]
    assert notice["message"]["text"] == "depth limit"
    assert notice["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("child/child")


def test_public_identity_filenames_and_empty_key(tmp_path):
    (tmp_path / "id_ed25519.pub").write_bytes(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH))
    (tmp_path / "id_rsa.pub").write_bytes(rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH))
    (tmp_path / "empty.pub").touch()
    result = scan(tmp_path)
    assert result.errors == 1
    assert [(f.rule_id, f.algorithm, f.severity) for f in result.findings] == [
        ("CS-016", "Ed25519", "INFO"), ("CS-016", "RSA-2048", "INFO")]


def test_secret_fields_and_filenames_across_formats(tmp_path):
    sentinel = "SYNTHETIC_ONLY_NO_AUTHORITY"
    cred = "github_pat_" + sentinel
    token = ".".join(base64.urlsafe_b64encode(s).decode().rstrip("=") for s in
                     (b'{"alg":"none"}', json.dumps({"note": sentinel}).encode(), b"fixture"))
    (tmp_path / (cred + ".py")).write_text("import jwt\njwt.decode(" + repr(token)
                                          + ", options={'verify_exp':False})")
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(b"synthetic-test-passphrase"))
    (tmp_path / "opaque.key").write_bytes(pem)
    (tmp_path / "broken.der").write_bytes(sentinel.encode())
    result = scan(tmp_path)
    assert result.errors == 1 and {"CS-009", "CS-021"} <= {f.rule_id for f in result.findings}
    for fmt in ("terminal", "markdown", "json", "sarif"):
        output = render(result, fmt)
        assert all(secret not in output for secret in (sentinel, cred, token, pem.splitlines()[1].decode()))


def test_mixed_bundle_partial_coverage(tmp_path):
    bundle = (Path(__file__).resolve().parents[1] / "examples/vulnerable-project/synthetic-chain.crt").read_bytes()
    (tmp_path / "bundle.pem").write_bytes(bundle + b"\n-----BEGIN CERTIFICATE-----\ninvalid\n")
    report = scan(tmp_path)
    assert report.errors == 1 and report.files_scanned == 0
    assert {f.algorithm for f in report.findings if f.rule_id == "CS-019"} == {"EC-secp256r1", "RSA-2048"}
    assert [f.algorithm for f in report.findings if f.rule_id == "CS-020"] == ["RSA", "RSA"]


def test_bounded_lexing_and_malformed_data(tmp_path):
    # A near-limit inert template, with the quote state carried across lines.
    (tmp_path / "readme.js").write_text("const tutorial = " + chr(96) + "\n" +
        ("example text " * 1250) + "\nRSA.Create(1024)\n" + chr(96) + ";\n")
    (tmp_path / "local.cnf").write_text("CipherString=" + "A" * 8193)
    (tmp_path / "input.json").write_text("[" * 129 + "]" * 129)
    report = scan(tmp_path)
    assert report.files_scanned == 1 and not report.findings
    assert report.skips == {"directive value limit": 1, "JSON nesting limit": 1}


def test_rule_catalog_end_to_end(tmp_path):
    fixtures = Path(__file__).resolve().parents[1] / "examples"
    for project in ("modern-project", "vulnerable-project"):
        shutil.copytree(fixtures / project, tmp_path / project)
    (tmp_path / "extras.py").write_text("""
import jwt
from Crypto.Cipher import ARC4, AES
from cryptography.hazmat.primitives.asymmetric import padding
padding.PKCS1v15()
ARC4.new(key)
AES.new(b'synthetic-bytes!', AES.MODE_CBC, iv=b'fixed test bytes')
jwt.decode(token, key, algorithms=['HS256','PS256'], options={'verify_exp':False})
""")
    (tmp_path / "id_ed25519.pub").write_bytes(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH))
    (tmp_path / "unknown.p12").write_bytes(b"synthetic opaque fixture")
    report = scan(tmp_path, Options(profile="pqc-readiness"))
    assert not report.errors
    assert {f.rule_id for f in report.findings} == set(CATALOG)
    assert len(CATALOG) == 25
    baseline = scan(tmp_path)
    emergency = scan(tmp_path, Options(profile="rsa-emergency"))
    assert [f.fingerprint for f in baseline.findings] == [f.fingerprint for f in emergency.findings]
    assert render(baseline, "json") == render(scan(tmp_path), "json")
    assert len({f.fingerprint for f in baseline.findings}) == len(baseline.findings)
    assert all(f.confidence == g.confidence for f, g in zip(baseline.findings, emergency.findings))


def test_disabled_verification_is_a_control_observation(tmp_path):
    (tmp_path / "auth.py").write_text("import jwt\njwt.decode(t,k,algorithms=['RS256'],options={'verify_signature':False})")
    report = scan(tmp_path, Options(profile="rsa-emergency"))
    assert not report.errors
    selection, bypass = report.findings
    assert selection.rule_id == "CS-005" and selection.detection_type == "algorithm selection"
    assert bypass.rule_id == "CS-006" and bypass.severity == "CRITICAL"
    assert json.loads(render(report, "json"))["summary"]["confirmed_dependencies"] == 0


def test_explicitly_included_descendant(tmp_path):
    (tmp_path / ".gitignore").write_text("service/**\n!service/kept.py\n")
    folder = tmp_path / "service"
    folder.mkdir()
    for name in ("kept.py", "ignored.py"):
        (folder / name).write_text("import jwt\njwt.encode(t,k,algorithm='RS256')")
    result = scan(tmp_path)
    assert not result.errors and result.files_scanned == 1
    assert [f.file for f in result.findings] == ["service/kept.py"]


def test_der_names_and_ssh_comments_cannot_select_a_parser(tmp_path):
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = ed25519.Ed25519PrivateKey.generate().public_key()
    cn = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "-----BEGIN SYNTHETIC LABEL")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(cn).issuer_name(cn).public_key(leaf)
            .serial_number(99).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))
            .sign(signer, hashes.SHA256()))
    (tmp_path / "leaf.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    ssh = leaf.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    (tmp_path / "id_example.pub").write_bytes(ssh + b" public note -----BEGIN SYNTHETIC LABEL")
    result = scan(tmp_path)
    assert not result.errors and [(f.rule_id, f.algorithm) for f in result.findings] == [
        ("CS-016", "Ed25519"), ("CS-019", "Ed25519"), ("CS-020", "RSA")]
    for fmt in ("terminal", "json", "sarif", "markdown"):
        assert "SYNTHETIC LABEL" not in render(result, fmt)
