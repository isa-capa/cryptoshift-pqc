from pathlib import Path
import os
import socket
import subprocess

import pytest

from cryptoshift.scanner.filesystem import discover
from cryptoshift.scanner.models import Options, Scan, display_path
from cryptoshift.scanner.safeio import write_report


def inventory(root, **kwargs):
    result = Scan("fixture", "baseline")
    names = [p.as_posix() for p, _, _ in discover(root, Options(**kwargs), result)]
    return names, result


def test_discovery_and_ignore(tmp_path):
    (tmp_path / ".gitignore").write_text("/top.py\n*.js\n!kept.js\n**/sub/deep.py\n")
    for name in ("top.py", "kept.js", "drop.js", "sub/top.py", "sub/deep.py",
                 "sub/nested/a.py", ".git/test.py", "build/code.go", "tests/a.c"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.touch()
    (tmp_path / "sub/.gitignore").write_text("nested/\n")
    names, result = inventory(tmp_path, exclude=("tests",))
    assert names == ["kept.js", "sub/top.py"]
    assert result.directories_skipped == 4 and not result.errors


def test_resource_limits(tmp_path):
    (tmp_path / "a.py").write_bytes(b"12345")
    (tmp_path / "b.py").touch()
    (tmp_path / "dir").mkdir()
    names, result = inventory(tmp_path, max_files=1, max_file_size=4, max_depth=0)
    assert names == [] and result.errors == 3
    assert set(result.skips) == {"size limit", "file limit", "depth limit"}


def test_exclusive_output(tmp_path):
    out = tmp_path / "existing.json"
    write_report(out, "original")
    with pytest.raises(OSError):
        write_report(out, "changed")
    assert out.read_text() == "original"


def test_symlinks(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "secret.py"
    target.write_text("private")
    root = tmp_path / "repo"
    root.mkdir()
    try:
        (root / "link.py").symlink_to(target)
        (root / "sub").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation unavailable for this account")
    names, result = inventory(root)
    assert names == [] and result.skips["redirection"] == 2
    with pytest.raises(OSError):
        write_report(root / "sub" / "new.json", "redirected")
    assert not (outside / "new.json").exists()


def test_control_characters_and_hardlinks(tmp_path):
    assert "\x1b" not in display_path(Path("bad\x1bname"))
    assert "eyJ" not in display_path(Path("eyJabc.abc.xyz.py"))
    one = tmp_path / "one.py"
    one.touch()
    os.link(one, tmp_path / "two.py")
    names, result = inventory(tmp_path)
    assert not names and result.errors == 2


@pytest.mark.skipif(os.name != "nt", reason="Windows junction")
def test_windows_junction(tmp_path):
    import _winapi
    target = tmp_path / "outside"
    target.mkdir()
    (target / "data.py").write_text("private")
    repo = tmp_path / "repo"
    repo.mkdir()
    link = repo / "junction"
    _winapi.CreateJunction(str(target), str(link))
    names, stats = inventory(repo)
    assert names == [] and stats.skips["redirection"] == 1
    with pytest.raises(OSError):
        inventory(link)
    with pytest.raises(OSError):
        write_report(link / "output.json", "redirect")
    assert not (target / "output.json").exists()


def test_malicious_inputs_offline_and_read_only(tmp_path, monkeypatch):
    from cryptoshift.scanner.engine import scan
    from cryptoshift.scanner.reporting import render
    secret = "DO_NOT_DISCLOSE_SYNTHETIC_SENTINEL"
    files = {
        "unsafe.py": f"raise RuntimeError('{secret}')\nimport jwt\njwt.decode('{secret}', options={{'verify_signature':False}})",
        "bad.xml": '<!DOCTYPE x SYSTEM "https://example.invalid/"><x/>',
        "pom.xml": '<!DOCTYPE a [<!ENTITY data SYSTEM "file:///private">]><dependency>&data;</dependency>',
        "settings.yml": "!!python/object/apply:os.system ['never execute']",
        "broken.py": f"if !!! {secret}",
        "bad.der": secret, "invalid.pem": "-----BEGIN CERTIFICATE-----\n" + secret,
        "encrypted.key": "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + secret + "\n-----END ENCRYPTED PRIVATE KEY-----",
        "opaque.p12": secret, "OOPS.json": '{"bad":', "bin.go": "\x00", "malformed.pub": secret,
    }
    for name, data in files.items():
        (tmp_path / name).write_bytes(data.encode())
    def forbidden(*a, **kw):
        pytest.fail("scanner attempted an external operation")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    from cryptography.hazmat.primitives import serialization
    for name in ("load_pem_private_key", "load_der_private_key", "load_ssh_private_key"):
        monkeypatch.setattr(serialization, name, forbidden)
    before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in tmp_path.iterdir()}
    result = scan(tmp_path)
    assert result.errors >= 7 and any(f.rule_id == "CS-021" for f in result.findings)
    for fmt in ("json", "terminal", "sarif", "markdown"):
        assert secret not in render(result, fmt)
    assert before == {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in tmp_path.iterdir()}


def test_unreadable_and_invalid_ignore(tmp_path, monkeypatch):
    from cryptoshift.scanner.safeio import Directory
    (tmp_path / "private.py").touch()
    with monkeypatch.context() as m:
        def denied(*_):
            raise PermissionError("secret-should-not-leak")
        m.setattr(Directory, "open_file", denied)
        names, result = inventory(tmp_path)
        assert not names and result.errors == 1 and "secret-" not in str(result)
    (tmp_path / ".gitignore").write_bytes(b"\xff")
    names, result = inventory(tmp_path)
    assert not names and result.skips["unusable ignore file"] == 1


def test_parser_limits(tmp_path):
    from cryptoshift.scanner.engine import scan
    (tmp_path / "long.js").write_text("x" * 20000)
    (tmp_path / "deep.py").write_text("x=" + "+1" * 3000)
    (tmp_path / "huge.json").write_text("[" * 3000 + "]" * 3000)
    assert scan(tmp_path).errors == 3


@pytest.mark.parametrize("options", [{"profile": "other"}, {"max_files": 0}, {"max_depth": 100},
                                     {"max_file_size": -1}, {"exclude": ("x" * 257,)}])
def test_invalid_limits(options):
    with pytest.raises(ValueError):
        Options(**options)


@pytest.mark.parametrize(("filename", "data"), [
    ("package.json", "[]"), ("package.json", '{"dependencies":true}'),
    ("x.pem", "-----BEGIN CERTIFICATE-----\n-----BEGIN PUBLIC KEY-----\n"),
    ("x.pem", "-----BEGIN bad\n"),
    ("x.pem", "-----BEGIN SOMETHING-----\n-----END SOMETHING-----\n"),
    ("x.pem", "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n" * 257),
    ("authorized_keys", "# only a comment\n" + "x" * 16400),
])
def test_malformed_selected_files(tmp_path, filename, data):
    from cryptoshift.scanner.engine import scan
    (tmp_path / filename).write_text(data)
    result = scan(tmp_path)
    assert result.errors == result.files_skipped == 1
    assert not result.files_scanned


def test_gitignore_rule_budget(tmp_path):
    (tmp_path / ".gitignore").write_text("\n".join("p"+str(i) for i in range(257)))
    assert inventory(tmp_path)[1].errors == 1


def test_ssh_format_label_and_comments(tmp_path):
    from cryptoshift.scanner.engine import scan
    (tmp_path / "authorized_keys").write_text('\n# fixture\nssh-dss placeholder\n')
    result = scan(tmp_path)
    assert [(f.algorithm, f.detection_type, f.line) for f in result.findings] == [
        ("DSA", "declaration", 3)]


@pytest.mark.skipif(os.name != "posix", reason="POSIX descriptor-relative traversal")
def test_file_replaced_during_discovery(tmp_path, monkeypatch):
    from cryptoshift.scanner.safeio import Directory
    repo = tmp_path / "repo"
    repo.mkdir()
    file = repo / "a.py"
    file.touch()
    outside = tmp_path / "outside.py"
    outside.write_text("out of scope")
    original = Directory.open_file
    def replaced(parent, name):
        file.unlink()
        file.symlink_to(outside)
        return original(parent, name)
    monkeypatch.setattr(Directory, "open_file", replaced)
    names, result = inventory(repo)
    assert not names and result.errors == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX special files")
def test_fifo_and_symlinked_ignore(tmp_path):
    os.mkfifo(tmp_path / "pipe.py")
    names, result = inventory(tmp_path)
    assert not names and result.skips["special file"] == 1
    (tmp_path / ".gitignore").symlink_to(tmp_path / "pipe.py")
    names, result = inventory(tmp_path)
    assert not names and result.errors == 1
