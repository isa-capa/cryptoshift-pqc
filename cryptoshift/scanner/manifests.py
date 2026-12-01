"""Direct declarations only. No package manager, entity resolution or network."""
import re
import tomllib
from pathlib import Path

from .models import CoverageGap, Emit
from .parsing import load_json, load_xml
from .source import code_lines

PACKAGES = {
    "python": {"cryptography", "pycryptodome", "pycryptodomex", "pyopenssl", "pyjwt", "python-jose",
               "pynacl", "liboqs-python", "oqs"},
    "node": {"jsonwebtoken", "jose", "node-rsa", "node-forge", "libsodium-wrappers",
             "libsodium-wrappers-sumo", "sodium-native", "openssl-wrapper"},
    "go": {"golang.org/x/crypto", "github.com/golang-jwt/jwt", "github.com/open-quantum-safe/liboqs-go",
           "github.com/cloudflare/circl"},
    "rust": {"rsa", "openssl", "openssl-sys", "ring", "rustls", "jsonwebtoken", "sodiumoxide",
             "oqs", "oqs-sys", "ed25519-dalek", "ml-kem", "ml-dsa"},
    "jvm": {"io.jsonwebtoken", "org.bouncycastle", "com.nimbusds", "com.auth0"},
    "dotnet": {"bouncycastle.cryptography", "portable.bouncycastle", "system.identitymodel.tokens.jwt",
               "microsoft.identitymodel.jsonwebtokens", "sodium.core", "nsec.cryptography"},
}


def inspect_manifest(path: Path, text: str, emit: Emit) -> None:
    name = path.name.lower()

    def package(ecosystem, value, line=None):
        if not isinstance(value, str):
            return
        value = value.lower()
        if value in PACKAGES[ecosystem]:
            emit("022", algorithm=value, line=line, kind="declaration",
                 evidence=f"Named {ecosystem} dependency")

    def requirement(spec, line=None):
        if isinstance(spec, str) and (m := re.match(r"^\s*([A-Za-z0-9._-]+)(?=\s|[;\[=<>!~@]|$)", spec)):
            package("python", re.sub(r"[-_.]+", "-", m[1]), line)

    if name.startswith("requirements"):
        for n, line in enumerate(text.splitlines(), 1):
            requirement(line, n)
    elif name == "package.json":
        obj = load_json(text)
        if not isinstance(obj, dict):
            raise CoverageGap("invalid package manifest")
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps = obj.get(section, {})
            if not isinstance(deps, dict):
                raise CoverageGap("invalid dependency table")
            for p in deps:
                package("node", p)
    elif name in {"pyproject.toml", "cargo.toml"}:
        stack = [("", tomllib.loads(text))]
        while stack:
            prefix, table = stack.pop()
            for key, val in table.items():
                full = (prefix + "." + key).lstrip(".")
                if name == "pyproject.toml":
                    if isinstance(val, list) and (full in {"project.dependencies", "build-system.requires"}
                            or prefix.startswith(("project.optional-dependencies", "dependency-groups"))):
                        for spec in val:
                            requirement(spec)
                    if prefix.startswith("tool.poetry.") and prefix.endswith("dependencies"):
                        package("python", key)
                elif prefix.split(".")[-1] in {"dependencies", "dev-dependencies", "build-dependencies"}:
                    package("rust", val.get("package", key) if isinstance(val, dict) else key)
                if isinstance(val, dict):
                    stack.append((full, val))
    elif name == "go.mod":
        group = False
        for n, raw in enumerate(text.splitlines(), 1):
            line = raw.partition("//")[0].strip()
            if line == "require (":
                group = True
            elif line == ")":
                group = False
            elif group or line.startswith("require "):
                fields = line.removeprefix("require ").split()
                if len(fields) >= 2:
                    package("go", re.sub(r"/v[2-9][0-9]*$", "", fields[0]), n)
    elif name.startswith("build.gradle"):
        for n, line, mask in code_lines(text, False):
            m = re.match(r'''\s*(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*["']([\w.]+):([\w.-]+):''', line)
            if m and mask.strip():
                jvm(m[1], m[2], package, n)
    else:
        root = load_xml(text)
        for node in root.iter():
            tag = node.tag.rsplit("}", 1)[-1]
            if name == "pom.xml" and tag == "dependency":
                fields = {child.tag.rsplit("}", 1)[-1]: (child.text or "").strip() for child in node}
                jvm(fields.get("groupId", ""), fields.get("artifactId", ""), package, None)
            elif tag in {"PackageReference", "PackageVersion", "package"}:
                package("dotnet", node.get("Include") or node.get("Update") or node.get("id"))


def jvm(group, artifact, package, line):
    if group in {"org.bouncycastle", "io.jsonwebtoken"} or (group, artifact) in {
            ("com.nimbusds", "nimbus-jose-jwt"), ("com.auth0", "java-jwt")}:
        package("jvm", group, line)
