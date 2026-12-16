"""Install one wheel in a clean venv and exercise its public CLI outside the checkout."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import venv

from jsonschema import validate

ROOT = Path(__file__).resolve().parents[1]


def exercise(wheel, work):
    envdir = work / "venv"
    venv.EnvBuilder().create(envdir)
    bin_dir = envdir / ("Scripts" if os.name == "nt" else "bin")
    python = bin_dir / ("python.exe" if os.name == "nt" else "python")
    cli = bin_dir / ("cryptoshift.exe" if os.name == "nt" else "cryptoshift")
    env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "PYTHONHOME"}}

    def run(*cmd, expected=0, cwd=work):
        result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=180)
        if result.returncode != expected:
            raise RuntimeError(f"{cmd[:2]} returned {result.returncode}: {result.stderr}")
        return result.stdout.strip()

    pip = [sys.executable, "-m", "pip", "--python", python]
    run(*pip, "install", "--disable-pip-version-check", wheel)
    run(*pip, "check")
    version = run(python, "-c", "from importlib.metadata import version; print(version('cryptoshift-pqc'))")
    assert run(cli, "--version") == run(python, "-m", "cryptoshift", "--version") == f"CryptoShift {version}"
    assert len(run(cli, "rules").splitlines()) == 25
    examples = work / "examples"
    shutil.copytree(ROOT / "examples", examples)
    vulnerable, modern = examples / "vulnerable-project", examples / "modern-project"
    assert "Files scanned: 4" in run(cli, "scan", ".", cwd=modern)
    schema = json.loads((ROOT / "docs/scan-report.schema.json").read_text("utf-8"))
    for project, profile, total in [(vulnerable, "baseline", 23), (vulnerable, "rsa-emergency", 23),
                                    (modern, "pqc-readiness", 11)]:
        report = json.loads(run(cli, "scan", project, "--profile", profile, "--format", "json"))
        validate(report, schema)
        assert report["summary"]["complete"] and len(report["findings"]) == total
    sarif = json.loads(run(cli, "scan", modern, "--format", "sarif", "--fail-on", "high"))
    validate(sarif, json.loads((ROOT / "tests/schemas/sarif-2.1.0.json").read_text("utf-8")))
    run(cli, "scan", vulnerable, "--fail-on", "high", expected=1)
    run(cli, "scan", work / "absent", expected=2)
    assert json.loads(run(cli, "rotate"))["retired_token_rejected"]
    assert json.loads(run(cli, "audit", examples / "legacy.json"))["findings"]
    assert json.loads(run(cli, "certs", vulnerable / "synthetic-chain.crt"))["certificates"]
    run(python, "-c", "from pathlib import Path; "
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; "
        "from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat; "
        "Path('identity.pub').write_bytes(Ed25519PrivateKey.generate().public_key()"
        ".public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH))")
    assert json.loads(run(cli, "ssh-key", work / "identity.pub"))["status"] == "classical-target-match"
    openssl = shutil.which("openssl")
    groups = subprocess.run([openssl, "list", "-tls1_3", "-tls-groups"], capture_output=True,
                            text=True) if openssl else None
    if groups and "x25519mlkem768" in groups.stdout.lower():
        assert json.loads(run(cli, "tls"))["group"] == "X25519MLKEM768"
        assert json.loads(run(cli, "sign"))["tampered_manifest_rejected"]
        print("TLS and ML-DSA integrations passed")
    else:
        run(cli, "tls", expected=1)
        run(cli, "sign", expected=1)
        print("Hybrid OpenSSL backend unavailable. Both commands returned the expected failure.")
    print(f"Installed wheel {version}: profiles, report schemas, exit codes and lab CLI passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="cryptoshift-install-") as folder:
        exercise(args.wheel.resolve(strict=True), Path(folder).resolve())
