"""Bounded, line-local API patterns for non-Python languages and shell commands."""
import re
from io import StringIO
from pathlib import Path

from .identifiers import jwt_algorithm, inventory
from .models import CoverageGap, Emit
from .settings import setting


def api(pattern):
    return re.compile(pattern, re.I)


# Matches must begin in code, outside a comment or a quoted string.
PATTERNS = (
    ("001", "RSA", "dependency", api(r'\b(?:import\s+(?:[\w.]+\s+)?["\x27]crypto/rsa["\x27]|(?:use|using|import)\s+(?:rsa::|java\.security\.interfaces\.RSA|Org\.BouncyCastle\.Crypto\.Parameters\.Rsa)|require\s*\(\s*["\x27]node-rsa["\x27])')),
    ("002", "RSA", "key generation", api(r'''\b(?:rsa\.GenerateKey\s*\(|RSA\.Create\s*\(|(?:crypto\.)?generateKeyPair(?:Sync)?\s*\(\s*["']rsa(?:-pss)?["']|RSA_generate_key_ex\s*\(|RsaPrivateKey::new\s*\(|openssl\s+(?:genrsa\b|genpkey\s+-algorithm\s+RSA\b)|ssh-keygen\s+-t\s+rsa\b)''')),
    ("002", "RSA", "key generation", api(r'''\bopenssl_pkey_new\s*\([^\n;]{0,500}\bOPENSSL_KEYTYPE_RSA\b''')),
    ("003", "RSA-OAEP", "encryption", api(r"""\b(?:rsa\.(?:Encrypt|Decrypt)OAEP|RSAEncryptionPadding\.Oaep\w*|RSA_PKCS1_OAEP_PADDING|OPENSSL_PKCS1_OAEP_PADDING)\b""")),
    ("003", "RSA-PKCS1v15", "encryption", api(r"\b(?:rsa\.(?:Encrypt|Decrypt)PKCS1v15|RSAEncryptionPadding\.Pkcs1|RSA_PKCS1_PADDING|OPENSSL_PKCS1_PADDING)\b")),
    ("003", "RSA", "encryption", api(r'''\bCipher\.getInstance\s*\(\s*["']RSA/(?:ECB|NONE)/(?:OAEP[\w-]*Padding|PKCS1Padding)''')),
    ("004", "RSA-PSS", "signing", api(r"\b(?:rsa\.SignPSS|RSASignaturePadding\.Pss|RSA_PKCS1_PSS_PADDING)\b")),
    ("004", "RSA-PSS", "verification", api(r"\brsa\.VerifyPSS\b")),
    ("004", "RSA-PKCS1v15", "verification", api(r"\brsa\.VerifyPKCS1v15\b")),
    ("004", "RSA-PKCS1v15", "signing", api(r"\brsa\.SignPKCS1v15\b")),
    ("004", "RSA", "signing", api(r'''\b(?:Signature\.getInstance|(?:crypto\.)?createSign)\s*\(\s*["'](?:MD5withRSA|RSA-MD5|SHA(?:1|256|384|512)withRSA|RSASSA-PSS|RSA-SHA(?:1|256|384|512))["']''')),
    ("004", "RSA", "verification", api(r'''\b(?:crypto\.)?createVerify\s*\(\s*["']RSA-SHA(?:1|256|384|512)["']''')),
    ("001", "RSA", "key factory", api(r'''\b(?:KeyPairGenerator|KeyFactory)\.getInstance\s*\(\s*["']RSA["']''')),
    ("010", "MD5", "signature", api(r'''\b(?:Signature\.getInstance|(?:crypto\.)?createSign)\s*\(\s*["'](?:MD5withRSA|RSA-MD5)["']''')),
    ("010", "SHA-1", "signature", api(r'''\b(?:Signature\.getInstance|(?:crypto\.)?createSign)\s*\(\s*["'](?:SHA1withRSA|RSA-SHA1)["']''')),
    ("010", "MD5", "hashing", api(r'''\b(?:MD5\.Create\s*\(|EVP_md5\s*\(|md5\.New\s*\(|(?:createHash|MessageDigest\.getInstance)\s*\(\s*["']MD5["'])''')),
    ("010", "SHA-1", "hashing", api(r'''\b(?:SHA1\.Create\s*\(|EVP_sha1\s*\(|sha1\.New\s*\(|(?:createHash|MessageDigest\.getInstance)\s*\(\s*["']SHA-?1["'])''')),
    ("012", "AES-ECB", "encryption", api(r'''\b(?:Cipher\.getInstance|createCipheriv)\s*\(\s*["']AES(?:/ECB/[\w-]+|-(?:128|192|256)-ECB)["']''')),
)
LEGACY = api(r'''\b(?:Cipher\.getInstance|createCipheriv|KeyPairGenerator\.getInstance)\s*\(\s*["'](DESede|3DES|DES|RC4|DSA)(?:/[^"']{1,80})?["']''')
JWT_API = api(r"\b(?:jwt|jsonwebtoken)\.(sign|verify|decode)\s*\(")


def code_lines(text, shell):
    inside = False
    quote = ""
    for number, raw in enumerate(StringIO(text, newline=None), 1):
        raw = raw.rstrip("\n")
        pos = 0
        line = list(raw)
        mask = list(raw)
        while pos < len(raw):
            if inside:
                end = raw.find("*/", pos)
                stop = len(raw) if end < 0 else end + 2
                line[pos:stop] = mask[pos:stop] = " " * (stop - pos)
                inside = end < 0
                pos = stop
                continue
            char = raw[pos]
            if quote:
                mask[pos] = " "
                if char == "\\" and pos + 1 < len(raw):
                    pos += 1
                    mask[pos] = " "
                elif char == quote:
                    quote = ""
            elif char in {'"', "'", chr(96)}:
                quote = char
                mask[pos] = " "
            elif raw.startswith("/*", pos):
                inside = True
                continue
            elif raw.startswith("//", pos) or shell and char == "#":
                line, mask = line[:pos], mask[:pos]
                break
            pos += 1
        if not shell and quote != chr(96) and not raw.endswith("\\"):
            quote = ""
        yield number, "".join(line), "".join(mask)


def comma_parts(text, mask):
    """Split at top-level commas; the mask has already consumed strings and comments."""
    start = depth = 0
    for index, char in enumerate(mask):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            yield text[start:index], mask[start:index]
            start = index + 1
    yield text[start:], mask[start:]


def literal_options(text, mask):
    start, end = text.find("{"), text.rfind("}")
    if not text.strip().startswith("{") or not text.strip().endswith("}"):
        return {}
    options = {}
    for part, _ in comma_parts(text[start+1:end], mask[start+1:end]):
        part = part.strip()
        if part.startswith(("...", "[")):
            options.clear()
        elif part:
            key, _, value = part.partition(":")
            options[key.strip().strip("'\"")] = value.strip()
    return options


JS_LITERAL = re.compile(r"""(['"])([\w-]{1,20})\1""")


def inspect_js_calls(text, mask, emit):
    line = 1
    last = work = 0
    work_limit = max(65536, 8 * len(text))
    for m in JWT_API.finditer(mask):
        line += mask.count("\n", last, m.start())
        last = m.start()
        def found(code, **kw):
            emit(code, line=line, **kw)
        method = m[1].lower()
        if method == "decode":
            found("007", kind="review", evidence="Decode-only API; subsequent verification requires review")
            continue
        start = m.end()
        depth = 1
        options = {}
        for end in range(start, min(start + 1024, len(mask))):
            work += 1
            if work > work_limit:
                raise CoverageGap("source expression budget")
            depth += (mask[end] == "(") - (mask[end] == ")")
            if not depth:
                args = list(comma_parts(text[start:end], mask[start:end]))
                if len(args) >= 3:
                    options = literal_options(*args[2])
                break
        selection = options.get("algorithm" if method == "sign" else "algorithms", "")
        elements = (selection[1:-1].rstrip().removesuffix(",").split(",")
                    if selection.startswith("[") and selection.endswith("]") else [selection])
        values = [match[2] for elem in elements if (match := JS_LITERAL.fullmatch(elem.strip()))]
        for val in values:
            jwt_algorithm(val, found, kind="operation", purpose="token " + method)
        if method == "verify":
            if re.fullmatch(r"\[\s*(?:jwt|jsonwebtoken)\.decode\([^)]{1,180}\)\.header\.alg\s*\]", selection):
                found("008", kind="operation", evidence="Allowlist reads an unverified token header")
            elif any(v.startswith("HS") for v in values) and any(v.startswith(("RS", "PS", "ES", "Ed")) for v in values):
                found("008", kind="configuration")
            elif not selection.startswith("[") or len(values) != len(elements) or not values:
                found("007", kind="review")
            if options.get("ignoreExpiration") == "true":
                found("009", kind="operation")


def inspect_source(path: Path, text: str, emit: Emit) -> None:
    shell = path.suffix.lower() in {".sh", ".bash", ".zsh", ".ps1", ".psm1", ".php"} or "dockerfile" in path.name.lower()
    js = path.suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".cjs", ".mjs"} and JWT_API.search(text)
    if js:
        js_text, js_mask = StringIO(), StringIO()
    for number, line, mask in code_lines(text, shell):
        if js:
            js_text.write(line + "\n")
            js_mask.write(mask + "\n")
        def found(code, **kw):
            emit(code, line=number, **kw)
        for code, alg, purpose, pattern in PATTERNS:
            for m in pattern.finditer(line):
                if mask[m.start()] == " ":
                    continue
                if shell and m[0].lower().startswith(("openssl ", "ssh-keygen ")):
                    prefix = mask[:m.start()].strip().lower()
                    if prefix and not (prefix == "run" or prefix.endswith((";", "|", "&"))):
                        continue
                kw = {}
                if code == "002":
                    # Only bind bit lengths in recognized API positions/options.
                    rest = line[m.end():].split(";", 1)[0][:350]
                    size = re.search(r"(?:modulusLength\s*:|rsa_keygen_bits:|private_key_bits['\x22]?\s*=>|-b\s+)\s*(\d{3,5})\b", rest)
                    if not size:
                        size = re.match(r"(?:\s*[\w.]+\s*,)?\s*(\d{3,5})\b", rest)
                    kw["size"] = int(size[1]) if size else None
                if code == "010" and purpose == "signature" or alg == "RSA-PKCS1v15" and code == "003":
                    kw["severity"] = "HIGH"
                selection = code == "001" or ".getinstance" in m[0].lower() or "PADDING" in m[0].upper()
                found(code, algorithm=alg, purpose=purpose, kind="declaration" if code == "001" else
                      "algorithm selection" if selection else "operation", confidence="MEDIUM", **kw)
        for m in LEGACY.finditer(line):
            if mask[m.start()] != " ":
                alg = "3DES" if m[1].lower() == "desede" else m[1].upper()
                found("011", algorithm=alg, purpose="signing" if alg == "DSA" else "encryption", kind="algorithm selection")
        for m in re.finditer(r'''\b(minVersion|maxVersion|ciphers|signature_algorithm|kem|group)\s*[:=]\s*["']([^"']{1,200})["']''', line, re.I):
            if mask[m.start()] != " ":
                setting(m[1], m[2], found)
        for m in re.finditer(r'''\b(?:openssl\s+genpkey\s+-algorithm\s+|KeyPairGenerator\.getInstance\(\s*["']|createCipheriv\(\s*["'])([\w-]{1,50})''', line, re.I):
            if mask[m.start()] != " ":
                inventory(m[1], found)
    if js:
        inspect_js_calls(js_text.getvalue(), js_mask.getvalue(), emit)
