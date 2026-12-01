"""Rule catalog, typed evidence construction and policy decisions."""
from dataclasses import dataclass
from hashlib import sha256
import json

from .models import Finding, LEVELS

RFC = "https://www.rfc-editor.org/rfc/rfc"
NIST = "https://csrc.nist.gov/pubs/"
RSA = RFC + "8017"
JWT = RFC + "8725"
SSH = RFC + "8332"
TLS = RFC + "8446"
TRANSITION = NIST + "sp/800/131/a/r2/final"
KEYS = NIST + "sp/800/57/pt1/r5/final"
STORAGE = "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html"
PQC = tuple(NIST + f"fips/{number}/final" for number in (203, 204, 205))
SIGN = "Stage compatible verifiers and independently trusted update roots before moving signers to a supported scheme such as ML-DSA."
TRANSPORT = "Test authenticated ephemeral key establishment and compatible hybrid ML-KEM groups. Provision fresh keys through a trusted channel."
AUTH = "Test ECDSA certificate compatibility and migrate issuer trust and verifier keys before switching authentication."
SSH_ACTION = "Test Ed25519 support, distribute verified host fingerprints and user keys, then retire superseded credentials."
JWT_ACTION = "Bind each trusted issuer key to a local algorithm allowlist. Test supported EdDSA or ECDSA identifiers and stage verifier rollover."
HASH = "Identify the integrity or signature requirement and select a supported collision-resistant hash for that purpose."
AEAD = "Test an authenticated cipher such as AES-GCM or ChaCha20-Poly1305 with managed keys and unique nonces."


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    algorithm: str
    purpose: str
    severity: str
    confidence: str
    types: str
    methodology: str
    recommendation: str
    references: tuple[str, ...]

    @property
    def description(self):
        return self.methodology + "."


def rule(code, title, category, algorithm, purpose, level, conf, types, method, action, *refs):
    return Rule("CS-" + code, title, category, algorithm, purpose, level, conf,
                types, method, action, refs)


CATALOG = {r.id: r for r in (
    rule("001", "RSA dependency declaration", "RSA", "RSA", "dependency", "INFO", "HIGH", "source", "Recognized RSA library import", "Trace consumers before scheduling key migration.", RSA),
    rule("002", "RSA key generation", "RSA", "RSA", "key generation", "LOW", "HIGH", "source", "Recognized key generator and optional literal bit length", "Inventory key lifetime and consumers. Stage compatible replacement keys and independently trusted verifiers.", RSA, KEYS),
    rule("003", "RSA encryption or key transport", "RSA", "RSA", "encryption", "LOW", "HIGH", "source", "RSA encryption API or padding selection", TRANSPORT, RSA),
    rule("004", "RSA signature operation", "RSA", "RSA", "signing", "LOW", "HIGH", "source", "RSA signing or verification API or padding selection", SIGN, RSA),
    rule("005", "JWT algorithm selection", "JWT", "JWT", "token authentication", "INFO", "HIGH", "source/configuration", "Recognized algorithm in a JWT algorithm argument or setting", JWT_ACTION, JWT, RFC+"7518"),
    rule("006", "JWT signature verification disabled", "JWT", "JWT", "verification", "CRITICAL", "HIGH", "source", "Literal verification bypass in a recognized decode API", "Require signature verification with trusted keys before accepting claims.", JWT),
    rule("007", "JWT algorithm policy needs review", "JWT", "JWT", "verification", "MEDIUM", "LOW", "source", "Local verification call lacks a visible literal allowlist", JWT_ACTION, JWT),
    rule("008", "JWT algorithm confusion risk", "JWT", "JWT", "verification", "HIGH", "HIGH", "source", "Token-header-derived algorithm selection or mixed symmetric and public-key allowlist", JWT_ACTION, JWT),
    rule("009", "JWT expiration check disabled", "JWT", "JWT", "verification", "HIGH", "HIGH", "source", "Literal expiration verification bypass", "Require expiry, validate token lifetime and test expired credentials.", JWT),
    rule("010", "Legacy hash", "hash", "hash", "hashing", "MEDIUM", "MEDIUM", "source/artifact", "Recognized hash API, certificate signature or explicit signature selection", HASH, TRANSITION),
    rule("011", "Legacy cipher or DSA", "legacy", "legacy", "encryption", "HIGH", "HIGH", "source/configuration", "Recognized cipher or DSA API or configured identifier", "For DSA, stage modern verifiers and signing keys. For legacy ciphers, migrate to authenticated encryption.", TRANSITION, STORAGE),
    rule("012", "ECB block mode", "symmetric", "AES-ECB", "encryption", "HIGH", "HIGH", "source/configuration", "Recognized AES ECB selection", AEAD, STORAGE),
    rule("013", "Embedded key material", "key management", "symmetric", "key storage", "HIGH", "HIGH", "source", "Key argument to a recognized cipher is a nonempty literal of a valid key length", "Provision fresh keys in a secrets manager and plan controlled re-encryption.", KEYS),
    rule("014", "Static IV or nonce", "key management", "symmetric", "encryption", "HIGH", "HIGH", "source", "Literal nonce or IV supplied to a recognized cipher API", "Generate IVs according to the mode and enforce per-key nonce uniqueness.", STORAGE),
    rule("015", "SSH authentication policy", "SSH", "SSH", "authentication", "INFO", "HIGH", "configuration", "Recognized SSH directive and algorithm modifier or key filename", SSH_ACTION, SSH, "https://man.openbsd.org/sshd_config"),
    rule("016", "SSH public key", "SSH", "SSH", "authentication", "INFO", "HIGH", "artifact", "Decoded OpenSSH public key type and size", SSH_ACTION, SSH),
    rule("017", "TLS protocol policy", "TLS", "TLS", "protocol", "INFO", "HIGH", "source/configuration", "Recognized protocol directive or version bound", "Set compatible minimum protocol versions and verify negotiated settings on authorized endpoints.", TLS),
    rule("018", "TLS key exchange or authentication", "TLS", "TLS", "authentication", "INFO", "HIGH", "source/configuration", "Recognized cipher-suite component in a cipher setting", TRANSPORT, TLS, "https://docs.openssl.org/3.5/man1/openssl-ciphers/"),
    rule("019", "Public key artifact", "public key", "public key", "key inventory", "INFO", "HIGH", "artifact", "Decoded public key or certificate subject public key", AUTH, KEYS),
    rule("020", "Certificate issuer signature", "certificate", "signature", "certificate signing", "INFO", "HIGH", "artifact", "Parsed signature algorithm OID independently of subject key", "Inspect each supplied issuer and trust anchor. Stage independently trusted replacement chains and test clients.", RSA, KEYS),
    rule("021", "Private or opaque key container", "key management", "unknown", "key storage", "MEDIUM", "MEDIUM", "artifact", "Container label or private key PEM envelope", "Verify ownership and storage controls privately. Investigate exposure and rotate through a trusted process if warranted.", KEYS),
    rule("022", "Cryptographic library declaration", "dependency", "library", "dependency", "INFO", "HIGH", "manifest", "Recognized package in a direct dependency declaration", "Identify consumers, resolved versions and cryptographic purposes during review.", KEYS),
    rule("023", "Algorithm inventory", "inventory", "algorithm", "algorithm selection", "INFO", "MEDIUM", "source/configuration", "Recognized classical, symmetric, hybrid, standardized or historical algorithm in API or configuration context", "Verify provider, parameters and interoperability. Validate each cryptographic purpose in deployment.", *PQC, RFC+"8032"),
    rule("024", "Crypto-agility evidence needs review", "agility", "unknown", "migration planning", "LOW", "LOW", "project", "Readiness profile observed a public-key component and requires independent rollout evidence", "Identify owners, replacement mechanisms, independent trust distribution and tested rollback procedures.", KEYS),
    rule("025", "RSA padding selection", "RSA", "RSA-PKCS1v15", "padding selection", "LOW", "MEDIUM", "source", "PKCS#1 v1.5 padding constructor with unresolved consumer", "Identify the consuming operation. Review encryption compatibility separately from signature verifier and trust-root migration.", RSA),
)}


def quantum(algorithm):
    a = algorithm.upper()
    if a == "X25519MLKEM768":
        return "hybrid"
    if a.startswith(("ML-KEM", "ML-DSA", "SLH-DSA")):
        return "standardized-pqc"
    if "KYBER" in a or "DILITHIUM" in a:
        return "historical-pqc"
    if a.startswith(("RSA", "SSH-RSA", "SSH-DSS", "DSA", "ECD", "ED", "X25519", "EC-",
                     "RS2", "RS3", "RS5", "PS2", "PS3", "PS5", "ES2", "ES3", "ES5")):
        return "classical-public-key"
    if a.startswith(("AES", "HS", "DES", "3DES", "RC4", "MD5", "SHA-1")):
        return "symmetric-or-hash"
    return "unknown"


def finding(code, file, profile, *, algorithm=None, size=None, purpose=None, line=None,
            column=None, kind="configuration", evidence=None, severity=None, confidence=None,
            recommendation=None):
    r = CATALOG["CS-" + code]
    algorithm = algorithm or r.algorithm
    purpose = purpose or r.purpose
    severity = severity or r.severity
    evidence = evidence or r.methodology
    status = quantum(algorithm) if code != "022" else "unknown"
    is_rsa = algorithm.upper().startswith(("RSA", "SSH-RSA", "RS2", "RS3", "RS5", "PS2", "PS3", "PS5"))
    active = kind in {"operation", "public artifact", "enabled configuration"}
    if is_rsa and size is not None and size < 2048:
        severity = max((severity, "HIGH"), key=LEVELS.index)
    if profile == "rsa-emergency" and is_rsa and active and purpose != "key generation":
        severity = max((severity, "HIGH"), key=LEVELS.index)
    if profile == "pqc-readiness" and status == "classical-public-key" and active:
        severity = max((severity, "MEDIUM"), key=LEVELS.index)
    stable_evidence = evidence.split(",", 1)[0] if evidence.startswith("Certificate SHA-256 ") else evidence
    identity = (r.id, file, line, column, algorithm, size, purpose, kind, stable_evidence)
    digest = sha256(json.dumps(identity, ensure_ascii=True).encode()).hexdigest()
    return Finding(r.id, r.title, r.category, severity, confidence or r.confidence, file,
                   line, column, algorithm, size, purpose, status, kind, evidence,
                   r.description, recommendation or r.recommendation, r.references, digest)
