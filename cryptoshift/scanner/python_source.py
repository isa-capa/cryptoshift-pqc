"""Syntactic Python analysis with local straight-line bindings, never imports target modules."""
import ast
from io import StringIO
import tokenize
import warnings

from .identifiers import inventory, jwt_algorithm
from .models import CoverageGap, Emit
from .settings import setting

RSA_MODULES = ("cryptography.hazmat.primitives.asymmetric.rsa", "Crypto.PublicKey.RSA",
               "Cryptodome.PublicKey.RSA")
GENERATORS = {RSA_MODULES[0] + ".generate_private_key", *(p + ".generate" for p in RSA_MODULES[1:])}
JWT_CALLS = {p + "." + method for p in ("jwt", "jose.jwt") for method in ("encode", "decode")}


def parse(text):
    # Bound expression depth before invoking CPython's recursive AST builder.
    count = statement = 0
    for tok in tokenize.generate_tokens(StringIO(text).readline):
        count += 1
        statement = 0 if tok.type == tokenize.NEWLINE or tok.string == "," else statement + 1
        if count > 120000 or statement > 600:
            raise CoverageGap("Python token limit")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(text)


def literal(node):
    return node.value if isinstance(node, ast.Constant) else None


def path_of(node, bindings):
    if isinstance(node, ast.Name):
        return bindings.get(node.id, ("", None))[0]
    if isinstance(node, ast.Attribute):
        return path_of(node.value, bindings) + "." + node.attr
    if isinstance(node, ast.Call):
        return path_of(node.func, bindings) + "()"
    return ""


def arg(call, index, name):
    return next((k.value for k in call.keywords if k.arg == name),
                call.args[index] if index is not None and index < len(call.args) else None)


def bit_size(call, path):
    bits = literal(arg(call, 1 if path.startswith("cryptography.") else 0, "key_size"
                       if path.startswith("cryptography.") else "bits"))
    return bits if type(bits) is int and 0 < bits <= 65536 else None


def inferred(node, bindings):
    if isinstance(node, ast.Name):
        return bindings.get(node.id, ("", None))
    name = path_of(node, bindings)
    if isinstance(node, ast.Call) and name[:-2] in GENERATORS:
        return "@rsa", bit_size(node, name[:-2])
    if name in {"jwt.get_unverified_header()", "jose.jwt.get_unverified_header()"}:
        return "@header", None
    if isinstance(node, ast.Subscript) and literal(node.slice) == "alg" and inferred(node.value, bindings)[0] == "@header":
        return "@header-alg", None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if (node.func.attr == "get" and literal(arg(node, 0, "key")) == "alg"
                and inferred(node.func.value, bindings)[0] == "@header"):
            return "@header-alg", None
        if node.func.attr in {"public_key", "publickey"}:
            return inferred(node.func.value, bindings)
    if isinstance(literal(node), bytes):
        return "@bytes", len(literal(node))
    if name.endswith(".aead.AESGCM()"):
        return "@gcm", None
    return name, None


def jwt_call(call, path, bindings, emit):
    signing = path.endswith(".encode")
    selection = arg(call, 2, "algorithm" if signing else "algorithms")
    elements = selection.elts if isinstance(selection, (ast.List, ast.Tuple, ast.Set)) else [selection]
    values = [literal(node) for node in elements]
    if signing:
        for alg in values:
            jwt_algorithm(alg, emit, kind="operation", purpose="token signing")
        return
    options = arg(call, 3, "options")
    controls = {}
    if isinstance(options, ast.Dict):
        for key, val in zip(options.keys, options.values):
            if not isinstance(key, ast.Constant):
                controls.clear()  # a later unpack or computed key may override earlier entries
            elif literal(key) in ("verify_signature", "verify_exp"):
                controls[literal(key)] = literal(val)
        for control, value in controls.items():
            if value is False:
                emit("006" if control == "verify_signature" else "009", kind="operation")
    bypass = controls.get("verify_signature") is False
    for alg in values:
        jwt_algorithm(alg, emit, kind="algorithm selection" if bypass else "operation",
                      purpose="token verification policy" if bypass else "token verification")
    if any(inferred(n, bindings)[0] == "@header-alg" for n in elements):
        emit("008", kind="operation", evidence="Allowlist reads an unverified token header")
    elif any(isinstance(v, str) and v.startswith("HS") for v in values) and any(
            isinstance(v, str) and v.startswith(("RS", "PS", "ES", "Ed")) for v in values):
        emit("008", kind="configuration", evidence="Allowlist mixes symmetric and asymmetric JWT families")
    elif not values or not all(isinstance(v, str) for v in values):
        emit("007", kind="review")


def inspect_call(node, bindings, emit, outer=None):
    name = path_of(node.func, bindings)
    if not name.startswith(("cryptography.", "Crypto.", "Cryptodome.", "hashlib.",
                            "jwt.", "jose.jwt.", "@rsa.", "@gcm.")):
        return
    rsa_method = ""
    if outer is not None and isinstance(outer.func, ast.Attribute):
        if inferred(outer.func.value, bindings)[0] == "@rsa":
            rsa_method = outer.func.attr
    if name in GENERATORS:
        emit("002", size=bit_size(node, name), kind="operation")
    elif name in JWT_CALLS:
        jwt_call(node, name, bindings, emit)
    elif name.startswith(("hashlib.", "cryptography.hazmat.primitives.hashes.")) and name.split(".")[-1].lower() in {"md5", "sha1"}:
        checksum = literal(arg(node, None, "usedforsecurity")) is False
        signature = rsa_method in {"sign", "verify"}
        emit("010", algorithm="MD5" if name.lower().endswith("md5") else "SHA-1", kind="operation",
             severity="HIGH" if signature else "INFO" if checksum else "MEDIUM",
             purpose="signature" if signature else "non-security checksum" if checksum else "hashing")
    elif name.endswith((".padding.OAEP", ".padding.PSS", ".padding.PKCS1v15")):
        scheme = name.rsplit(".", 1)[1]
        if rsa_method not in ("sign", "verify", "encrypt", "decrypt"):
            emit({"PSS": "004", "OAEP": "003", "PKCS1v15": "025"}[scheme],
                 algorithm="RSA-" + scheme, kind="algorithm selection",
                 purpose={"OAEP": "encryption", "PSS": "signing", "PKCS1v15": "padding selection"}[scheme])
    elif name.endswith((".PKCS1_OAEP.new", ".PKCS1_v1_5.new", ".pss.new", ".pkcs1_15.new")) and name.startswith(("Crypto.", "Cryptodome.")):
        signing = ".Signature." in name
        emit("004" if signing else "003", algorithm="RSA-" + name.split(".")[-2],
             purpose="signing" if signing else "encryption", kind="algorithm selection")
    elif isinstance(node.func, ast.Attribute):
        receiver, bits = inferred(node.func.value, bindings)
        method = node.func.attr
        if receiver == "@rsa" and method in {"sign", "verify", "encrypt", "decrypt"}:
            signature = method in ("sign", "verify")
            arguments = [*node.args, *(kw.value for kw in node.keywords)]
            schemes = {"PKCS1v15": "RSA-PKCS1v15", "PSS": "RSA-PSS", "OAEP": "RSA-OAEP"}
            scheme = next((label for a in arguments for token, label in schemes.items()
                           if path_of(a, bindings).endswith(".padding." + token + "()")), "RSA")
            emit("004" if signature else "003", size=bits, algorithm=scheme, kind="operation",
                 purpose={"sign": "signing", "verify": "verification", "encrypt": "encryption", "decrypt": "decryption"}[method],
                 severity="HIGH" if not signature and scheme == "RSA-PKCS1v15" else "LOW")
        if receiver == "@gcm" and method == "encrypt" and inferred(arg(node, 0, "nonce"), bindings)[0] == "@bytes":
            emit("014", algorithm="AES-GCM", kind="operation")
    if name.endswith((".Cipher.AES.new", ".aead.AESGCM", ".algorithms.AES")):
        key = inferred(arg(node, 0, "key"), bindings)
        if key[0] == "@bytes" and key[1] in {16, 24, 32}:
            emit("013", algorithm="AES", size=key[1] * 8, kind="operation")
        if name.endswith(".new"):
            mode = path_of(arg(node, 1, "mode"), bindings)
            if mode.endswith(".AES.MODE_ECB"):
                emit("012", kind="operation")
            if mode.endswith((".MODE_CBC", ".MODE_CFB", ".MODE_OFB", ".MODE_GCM", ".MODE_EAX")):
                if any(inferred(arg(node, 2, kw), bindings)[0] == "@bytes" for kw in ("iv", "IV", "nonce")):
                    emit("014", algorithm="AES", kind="operation")
    if name.endswith(".ciphers.Cipher") and path_of(arg(node, 0, "algorithm"), bindings).endswith(".algorithms.AES()"):
        if path_of(arg(node, 1, "mode"), bindings).endswith(".modes.ECB()"):
            emit("012", kind="operation")
    if name.endswith((".Cipher.DES.new", ".Cipher.DES3.new", ".Cipher.ARC4.new", ".algorithms.TripleDES",
                      ".algorithms.ARC4", ".dsa.generate_private_key", ".DSA.generate")):
        alg = "DSA" if ".dsa." in name.lower() else "RC4" if "ARC4" in name else "3DES" if "DES3" in name or "TripleDES" in name else "DES"
        emit("011", algorithm=alg, purpose="signing" if alg == "DSA" else "encryption", kind="operation")
    if name.endswith((".Ed25519PrivateKey.generate", ".Ed448PrivateKey.generate", ".X25519PrivateKey.generate", ".ec.ECDSA")):
        alg = next(a for a in ("Ed25519", "Ed448", "X25519", "ECDSA") if a in name)
        inventory(alg, emit, kind="operation")


def inspect_python(text: str, emit: Emit) -> None:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    tree = parse(text)
    lines = text.split("\n")

    def block(stmts, bindings):
        for stmt in stmts:
            def located(node, code, **kwargs):
                prefix = lines[node.lineno - 1].encode("utf-8")[:node.col_offset]
                emit(code, line=node.lineno, column=len(prefix.decode("utf-8")) + 1, **kwargs)

            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for a in stmt.names:
                    full = ((stmt.module or "") + "." + a.name) if isinstance(stmt, ast.ImportFrom) else a.name
                    local = a.asname or a.name.split(".")[0]
                    if isinstance(stmt, ast.ImportFrom) and stmt.level:
                        bindings.pop(local, None)
                        continue
                    bindings[local] = (full if a.asname or isinstance(stmt, ast.ImportFrom) else local, None)
                    if any(full == module or full.startswith(module + ".") for module in RSA_MODULES):
                        located(stmt, "001", kind="declaration")
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scoped = bindings.copy()
                if hasattr(stmt, "args"):
                    for a in ast.walk(stmt.args):
                        if isinstance(a, ast.arg):
                            scoped.pop(a.arg, None)
                block(stmt.body, scoped)
                bindings.pop(stmt.name, None)
                continue
            stack = [(n, None) for n in ast.iter_child_nodes(stmt)]
            while stack:
                node, outer = stack.pop()
                if isinstance(node, (ast.stmt, ast.ExceptHandler, ast.match_case)):
                    continue
                if isinstance(node, ast.Call):
                    inspect_call(node, bindings, lambda code, **kw: located(node, code, **kw), outer)
                stack.extend((n, node if isinstance(node, ast.Call) else outer) for n in ast.iter_child_nodes(node))
            for field in ("body", "orelse", "finalbody"):
                if nested := getattr(stmt, field, None):
                    scoped = bindings.copy()
                    targets = ([stmt.target] if isinstance(stmt, (ast.For, ast.AsyncFor)) else
                               [item.optional_vars for item in stmt.items if item.optional_vars is not None]
                               if isinstance(stmt, (ast.With, ast.AsyncWith)) else [])
                    for target in targets:
                        for child in ast.walk(target):
                            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                                scoped.pop(child.id, None)
                    block(nested, scoped)
            for branch in (*getattr(stmt, "handlers", ()), *getattr(stmt, "cases", ())):
                scoped = bindings.copy()
                if isinstance(branch, ast.ExceptHandler):
                    scoped.pop(branch.name, None)
                block(branch.body, scoped)
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                value = inferred(stmt.value, bindings)
                for target in targets:
                    if isinstance(target, (ast.Tuple, ast.List)):
                        for child in ast.walk(target):
                            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                                bindings.pop(child.id, None)
                    if isinstance(target, ast.Attribute) and target.attr in ("minimum_version", "maximum_version"):
                        name = path_of(stmt.value, bindings)
                        if name.startswith("ssl.TLSVersion."):
                            version = name.rsplit(".", 1)[-1].replace("_", ".")
                            setting("minversion" if target.attr == "minimum_version" else "maxversion",
                                    version, lambda code, **kw: located(stmt, code, **kw))
                    if isinstance(target, ast.Name):
                        bindings[target.id] = value
                        if target.id.lower() in {"algorithm", "signature_algorithm", "group", "kem", "cipher"} and isinstance(literal(stmt.value), str):
                            inventory(literal(stmt.value), lambda code, **kw: located(stmt, code, **kw))
            elif not isinstance(stmt, (ast.Expr, ast.Return)):
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                        bindings.pop(node.id, None)
    block(tree.body, {})
