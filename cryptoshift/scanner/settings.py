"""Interpret local declarations without inferring negotiated settings."""
from pathlib import Path
import re
import tomllib

from .identifiers import JWT_ALGS, inventory, jwt_algorithm
from .models import CoverageGap, Emit
from .parsing import load_json, load_xml
from .rules import AUTH

SSH_ALGS = {"ssh-rsa": "RSA-SHA1", "rsa-sha2-256": "RSA-SHA256", "rsa-sha2-512": "RSA-SHA512",
            "ssh-dss": "DSA", "ssh-ed25519": "Ed25519",
            **{"ecdsa-sha2-nistp" + str(n): "ECDSA" for n in (256, 384, 521)}}
SSH_KEYS = {"hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes",
            "casignaturealgorithms", "hostbasedacceptedalgorithms"}
VERSIONS = {"tlsv1": "TLS 1.0", "tlsv1.0": "TLS 1.0", "tlsv1.1": "TLS 1.1",
            "tlsv1.2": "TLS 1.2", "tlsv1.3": "TLS 1.3"}
for version in list(VERSIONS):
    VERSIONS[version.replace("v", "")] = VERSIONS[version]

IANA_BULK = re.compile(r"(?:AES|CAMELLIA|ARIA)_(?:128|256)_(?:CBC|GCM)_SHA(?:256|384)?|"
                       r"3DES_EDE_CBC_SHA|DES_CBC_SHA|RC4_128_(?:SHA|MD5)|NULL_(?:SHA(?:256)?|MD5)|"
                       r"CHACHA20_POLY1305_SHA256")
OPENSSL_BULK = re.compile(r"(?:AES|CAMELLIA|ARIA)(?:128|256)-(?:GCM-)?SHA(?:256|384)?|"
                          r"DES-CBC3-SHA|RC4-(?:SHA|MD5)|CHACHA20-POLY1305")


def cipher_family(token):
    if token in {"KRSA", "RSA"} or OPENSSL_BULK.fullmatch(token) and token != "CHACHA20-POLY1305":
        return "static"
    if token in {"ARSA", "AECDSA"}:
        return "RSA" if token == "ARSA" else "ECDSA"
    for prefix, family in (("TLS_RSA_WITH_", "static"), ("TLS_ECDHE_RSA_WITH_", "RSA"),
                           ("TLS_DHE_RSA_WITH_", "RSA"), ("TLS_ECDHE_ECDSA_WITH_", "ECDSA")):
        if token.startswith(prefix) and IANA_BULK.fullmatch(token[len(prefix):]):
            return family
    for prefix, family in (("ECDHE-RSA-", "RSA"), ("DHE-RSA-", "RSA"), ("ECDHE-ECDSA-", "ECDSA")):
        if token.startswith(prefix) and OPENSSL_BULK.fullmatch(token[len(prefix):]):
            return family
    return None


def cipher_list(value, emit):
    words = re.split(r"[\s,:]+", value.upper())
    permanent = {w[1:] for w in words if w.startswith("!")}
    removed = {w[1:]: i for i, w in enumerate(words) if w.startswith("-")}
    for i, word in enumerate(words):
        token = word.lstrip("!+-")
        family = cipher_family(token)
        if not family:
            continue
        aliases = {token, "ARSA" if family in {"static", "RSA"} else "AECDSA"}
        if family == "static":
            aliases.update(("KRSA", "RSA"))
        if word.startswith(("!", "-")) or aliases & permanent or any(removed.get(a, -1) > i for a in aliases):
            state = "disabled configuration"
        elif word.startswith("+"):
            state = "unknown configuration"
        else:
            state = "enabled configuration"
        static = family == "static"
        emit("018", algorithm="RSA" if static else family, kind=state,
             purpose="key transport" if static else "authentication",
             severity="HIGH" if static and state == "enabled configuration" else "INFO",
             evidence="Static RSA cipher selector" if static else "TLS authentication cipher selector",
             **({} if static else {"recommendation": AUTH}))


def setting(key: str, value: str, emit: Emit) -> None:
    k = key.casefold()
    if k in SSH_KEYS:
        state = "disabled configuration" if value.startswith("-") else "enabled configuration"
        purpose = ("certificate signing" if k == "casignaturealgorithms" else
                   "host authentication" if k in ("hostkeyalgorithms", "hostbasedacceptedalgorithms")
                   else "user authentication")
        for token in value.lstrip("+-^").split(","):
            alg = SSH_ALGS.get(token)
            if alg:
                emit("015", algorithm=alg, purpose=purpose, kind=state,
                     severity="HIGH" if state.startswith("enabled") and token in {"ssh-rsa", "ssh-dss"} else "INFO")
            elif "*" in token or "?" in token:
                emit("015", kind="unknown configuration", confidence="LOW", evidence="SSH algorithm wildcard requires effective configuration review")
    elif k in {"hostkey", "identityfile"} and re.search(r"(?:^|[/\\])(?:ssh_host_rsa_key|id_rsa)$", value, re.I):
        emit("015", algorithm="RSA", kind="configuration", confidence="MEDIUM",
             purpose="host authentication" if k == "hostkey" else "user authentication",
             evidence="Conventional RSA key filename in SSH directive")
    elif k in {"ssl_protocols", "sslprotocol", "minprotocol", "maxprotocol", "minversion",
               "maxversion", "tls_version", "minimum_protocol_version", "protocols"}:
        for word in re.split(r"[\s,:|]+", value):
            alg = VERSIONS.get(word.lstrip("+-!").lower())
            if alg:
                disabled = word.startswith(("-", "!"))
                upper = k in {"maxprotocol", "maxversion"}
                lower = k in {"minprotocol", "minversion", "minimum_protocol_version"}
                state = "disabled configuration" if disabled else "version bound" if upper or lower else "enabled configuration"
                emit("017", algorithm=alg, kind=state,
                     severity="HIGH" if not disabled and alg in ("TLS 1.0", "TLS 1.1") else "INFO",
                     evidence="TLS maximum version" if upper else "TLS minimum version" if lower else "Local TLS protocol directive")
    elif k in {"ssl_ciphers", "sslciphersuite", "cipherstring", "ciphers", "cipher_suites", "ciphersuites"}:
        cipher_list(value, emit)
    elif k in {"jwt_algorithm", "jwt_algorithms", "jwt_alg", "algorithm", "algorithms", "alg"}:
        for token in re.findall(r"[\w-]+", value):
            if token == "none" and k not in {"jwt_algorithm", "jwt_algorithms", "jwt_alg", "alg"}:
                continue
            if token in JWT_ALGS and (k.startswith("jwt") or k == "alg" or token not in {"Ed25519", "Ed448"}):
                jwt_algorithm(token, emit, kind="enabled configuration")
            else:
                inventory(token, emit)
    elif k == "kexalgorithms":
        kind = "disabled configuration" if value.startswith("-") else "enabled configuration"
        inventory(value.lstrip("+-^"), emit, kind=kind)
    elif k in {"signature_algorithm", "kem", "groups", "curves", "group",
               "ssl_ecdh_curve", "cipher", "encryption", "software_signing", "key_exchange"}:
        inventory(value, emit)
        if value.upper() in {"DES", "3DES", "RC4", "DSA", "AES-ECB"}:
            emit("012" if value.upper() == "AES-ECB" else "011", algorithm=value.upper(),
                 purpose="signing" if value.upper() == "DSA" else "encryption", kind="enabled configuration")


def inspect_settings(path: Path, text: str, emit: Emit) -> None:
    suffix = path.suffix.lower()
    if suffix == ".xml":
        for node in load_xml(text).iter():
            setting(node.tag.rsplit("}", 1)[-1], (node.text or "").strip(), emit)
            for key, val in node.attrib.items():
                setting(key, val, emit)
            if "key" in node.attrib and "value" in node.attrib:
                setting(node.attrib["key"], node.attrib["value"], emit)
        return
    if suffix in {".json", ".toml"}:
        document = load_json(text) if suffix == ".json" else tomllib.loads(text)
        stack = [document]
        while stack:
            obj = stack.pop()
            if isinstance(obj, dict):
                for key, val in obj.items():
                    for item in val if isinstance(val, list) else (val,):
                        if isinstance(item, str):
                            setting(key, item, emit)
                        elif isinstance(item, (list, dict)):
                            stack.append(item)
            elif isinstance(obj, list):
                stack.extend(obj)
        return
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.partition("#")[0].strip().rstrip(";")
        match = re.match(r"""["']?([\w.-]{1,80})["']?""", line)
        if match and line[match.end():match.end()+1] in {" ", "\t", ":", "="}:
            val = line[match.end():].lstrip()
            if val.startswith((":", "=")):
                val = val[1:].lstrip()
            if len(val) > 8192:
                raise CoverageGap("directive value limit")
            setting(match[1], val.strip("\"'"), lambda code, **kw: emit(code, line=number, **kw))
        elif line.startswith("<") and (match := re.fullmatch(r"<(\w{1,80})>([^<>]+)</\1>", line)):
            setting(match[1], match[2], lambda code, **kw: emit(code, line=number, **kw))
