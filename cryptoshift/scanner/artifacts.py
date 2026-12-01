"""Decode only public objects. Evidence contains allowlisted metadata."""
from hashlib import sha256
from pathlib import Path
import shlex
import re

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from ..inspect import certificate_details, key_type, public_key_bits, ssh_inventory
from .models import CoverageGap, Emit


def certificate(cert: x509.Certificate, emit: Emit) -> None:
    row = certificate_details(cert)
    # Validity changes with the date. Keep it out of the finding identity.
    label = f"Certificate SHA-256 {row['fingerprint']}, CA={row['ca']}"
    emit("019", algorithm=row["public_key"], size=row["key_size"], kind="public artifact",
         purpose="CA public key" if row["ca"] else "certificate public key",
         evidence=f"{label}, {row['validity']}")
    oid = row["signature_oid"] if len(row["signature_oid"]) <= 96 else "oversized OID withheld"
    emit("020", algorithm=row["signature_algorithm"], kind="public artifact",
         evidence=f"{label}, signature OID {oid}, hash {row['signature_hash'] or 'intrinsic or unknown'}")
    if row["signature_hash"] in {"md5", "sha1"}:
        emit("010", algorithm="MD5" if row["signature_hash"] == "md5" else "SHA-1",
             kind="public artifact", purpose="certificate signing", severity="HIGH", evidence=label)


def public(key, emit):
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    emit("019", algorithm=key_type(key), size=public_key_bits(key), kind="public artifact",
         evidence="Public key SHA-256 " + sha256(der).hexdigest(),
         recommendation="Identify the owner and consuming protocols. Stage compatible keys and distribute trust independently.")


def ssh_keys(data: bytes, emit: Emit) -> None:
    for number, raw in enumerate(data.decode("utf-8-sig").splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if len(raw) > 16384:
            raise CoverageGap("SSH record limit")
        # Read only the optional options field, key type and blob. Comments
        # may contain arbitrary unmatched quotes and are never reported.
        lexer = shlex.shlex(raw, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        types = {"ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256",
                 "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}
        alg = lexer.get_token()
        if alg not in types:
            alg = lexer.get_token()
        blob = lexer.get_token()
        if alg not in types or not blob:
            raise CoverageGap("unrecognized SSH record")
        if alg == "ssh-dss":
            emit("016", algorithm="DSA", line=number, kind="declaration", confidence="MEDIUM",
                 severity="HIGH", evidence="Legacy DSA key format label")
        else:
            row = ssh_inventory(f"{alg} {blob}".encode("ascii"))
            emit("016", algorithm=row["public_key"], size=row["key_size"], line=number,
                 kind="public artifact", evidence="Decoded SSH public key, signature negotiation unknown")


def inspect_artifact(path: Path, data: bytes, emit: Emit) -> None:
    suffix = path.suffix.lower()
    data = data.removeprefix(b"\xef\xbb\xbf")
    if not data.startswith(b"\x30") and re.search(rb"(?m)^[ \t]*-----BEGIN ", data):
        count = 0
        envelope = None
        block = []
        for line in data.splitlines():
            line = line.strip()
            if line.startswith(b"-----BEGIN "):
                if envelope is not None:
                    raise CoverageGap("malformed PEM envelope")
                envelope = line[11:-5]
                if len(envelope) > 64 or not line.endswith(b"-----"):
                    raise CoverageGap("malformed PEM label")
                block = []
                if b"PRIVATE KEY" in envelope:
                    emit("021", kind="format metadata", evidence="Private key PEM label, contents withheld")
                count += 1
                if count > 256:
                    raise CoverageGap("PEM bundle limit")
            if envelope in (b"CERTIFICATE", b"PUBLIC KEY", b"RSA PUBLIC KEY"):
                block.append(line)
            if envelope is not None and line == b"-----END " + envelope + b"-----":
                if envelope == b"CERTIFICATE":
                    certificate(x509.load_pem_x509_certificate(b"\n".join(block)), emit)
                elif block:
                    public(serialization.load_pem_public_key(b"\n".join(block)), emit)
                elif b"PRIVATE KEY" not in envelope:
                    raise CoverageGap("unsupported PEM container")
                envelope = None
        if envelope is not None or not count:
            raise CoverageGap("incomplete PEM envelope")
    elif suffix in {".key", ".p12", ".pfx"} or (not suffix and path.name.lower().startswith("id_")):
        emit("021", kind="format metadata", confidence="LOW", evidence="Opaque key container filename")
    elif path.name.lower().startswith("authorized_keys") or suffix == ".pub" and not data.startswith(b"\x30"):
        if suffix == ".pub" and not any(line.strip() and not line.lstrip().startswith(b"#") for line in data.splitlines()):
            raise CoverageGap("empty public key file")
        ssh_keys(data, emit)
    else:
        try:
            cert = x509.load_der_x509_certificate(data)
        except ValueError:
            try:
                key = serialization.load_der_public_key(data)
            except (ValueError, UnsupportedAlgorithm):
                emit("021", kind="format metadata", confidence="LOW", evidence="Unidentified binary container")
                raise CoverageGap("unrecognized binary artifact") from None
            public(key, emit)
        else:
            certificate(cert, emit)
