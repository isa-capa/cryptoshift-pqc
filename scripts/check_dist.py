"""Compare both archives with the reviewed runtime sources before installation."""
import argparse
from base64 import urlsafe_b64encode
from configparser import ConfigParser
import csv
from email.parser import BytesParser
from hashlib import sha256
from io import StringIO
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib
import zipfile

from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check(files, expected, metadata_file, version):
    require(set(files) == expected, f"Unexpected archive inventory: {set(files) ^ expected}")
    for name, data in files.items():
        if name.startswith("cryptoshift/") or name in {".gitignore", "LICENSE", "pyproject.toml", "README.md"}:
            require(data == (ROOT / name).read_bytes(), f"Source mismatch in {name}")
    meta = BytesParser().parsebytes(files[metadata_file])
    require(meta["Name"] == "cryptoshift-pqc" and meta["Version"] == version, "Name/version mismatch")
    require(meta["License-Expression"] == "MIT" and meta["License-File"] == "LICENSE", "License mismatch")
    require(meta["Description-Content-Type"] == "text/markdown", "Missing Markdown metadata")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    require(meta.get_payload(decode=True).decode("utf-8").splitlines() == readme.splitlines(), "README mismatch")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    require(meta["Requires-Python"] == project["requires-python"], "Python requirement mismatch")
    dependencies = {Requirement(value) for value in meta.get_all("Requires-Dist")}
    expected_deps = {Requirement(spec) for spec in project["dependencies"]}
    for extra, specs in project["optional-dependencies"].items():
        expected_deps.update(Requirement(f'{spec}; extra == "{extra}"') for spec in specs)
    require(dependencies == expected_deps, "Dependency metadata mismatch")
    for filename, specs in [("requirements.txt", project["dependencies"]),
                            ("requirements-dev.txt", project["optional-dependencies"]["dev"])]:
        lines = (ROOT / filename).read_text("utf-8").splitlines()
        pins = {Requirement(line) for line in lines if line and not line.startswith(("#", "-r "))}
        require(pins == {Requirement(spec) for spec in specs}, f"Dependency drift in {filename}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--tag", help="Require a release tag matching the built version")
    args = parser.parse_args()
    source = (ROOT / "cryptoshift/__init__.py").read_text("utf-8")
    version = re.search(r'^__version__ = "([^"]+)"$', source, re.MULTILINE)[1]
    if args.tag:
        require(args.tag == f"v{version}", "Tag does not match package version")
    stem = f"cryptoshift_pqc-{version}"
    wheel = args.directory / f"{stem}-py3-none-any.whl"
    sdist = args.directory / f"{stem}.tar.gz"
    require(set(args.directory.iterdir()) == {wheel, sdist}, "Expected exactly the wheel and sdist")
    tracked = subprocess.check_output(["git", "ls-files", "--", "cryptoshift"], cwd=ROOT, text=True)
    modules = {name for name in tracked.splitlines() if name.endswith(".py")}
    with tarfile.open(sdist, "r:gz") as archive:
        files = {}
        for item in archive:
            require(item.name.startswith(stem + "/"), "Unexpected source archive root")
            name = item.name.removeprefix(stem + "/")
            require(item.isfile() and name not in files, "Unexpected or duplicate source archive member")
            files[name] = archive.extractfile(item).read()
        check(files, modules | {".gitignore", "README.md", "LICENSE", "pyproject.toml", "PKG-INFO"},
              "PKG-INFO", version)
    info = stem + ".dist-info/"
    with zipfile.ZipFile(wheel) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
        require(len(files) == len(archive.infolist()), "Duplicate wheel member")
        names = {"METADATA", "WHEEL", "RECORD", "licenses/LICENSE", "entry_points.txt"}
        check(files, modules | {info + name for name in names}, info + "METADATA", version)
        require(files[info + "licenses/LICENSE"] == (ROOT / "LICENSE").read_bytes(), "Wheel license mismatch")
        entry = ConfigParser()
        entry.read_string(files[info + "entry_points.txt"].decode())
        require(dict(entry["console_scripts"]) == {"cryptoshift": "cryptoshift.__main__:main"}, "CLI mismatch")
        record = info + "RECORD"
        rows = list(csv.reader(StringIO(files[record].decode("utf-8"))))
        require(len(rows) == len(files) and {row[0] for row in rows} == set(files), "Incomplete RECORD")
        for name, digest, size in rows:
            if name == record:
                require((digest, size) == ("", ""), "Unexpected RECORD self-hash")
                continue
            data = files[name]
            encoded = urlsafe_b64encode(sha256(data).digest()).rstrip(b"=").decode("ascii")
            require((digest, size) == ("sha256=" + encoded, str(len(data))), f"Invalid RECORD for {name}")
    for path in [wheel, sdist]:
        print(f"{sha256(path.read_bytes()).hexdigest()}  {path.name}")


if __name__ == "__main__":
    main()
