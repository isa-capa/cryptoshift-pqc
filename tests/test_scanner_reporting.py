import json
from pathlib import Path
import sys

from jsonschema import Draft4Validator, Draft202012Validator
import pytest

from cryptoshift.__main__ import main
from cryptoshift import __version__
from cryptoshift.scanner.engine import scan
from cryptoshift.scanner.models import Scan, display_path
from cryptoshift.scanner.reporting import render
from cryptoshift.scanner.rules import finding

ROOT = Path(__file__).resolve().parents[1]
SARIF = json.loads((ROOT / "tests/schemas/sarif-2.1.0.json").read_text(encoding="utf-8"))
REPORT = json.loads((ROOT / "docs/scan-report.schema.json").read_text(encoding="utf-8"))


def cli(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["cryptoshift", *map(str, argv)])
    with pytest.raises(SystemExit) as exc:
        main()
    captured = capsys.readouterr()
    return exc.value.code, captured.out, captured.err


def test_validate_schemas_and_fingerprints():
    project = ROOT / "examples/vulnerable-project"
    first = scan(project)
    second = scan(project)
    assert first.findings and not first.errors
    for fmt, cls, schema in [("json", Draft202012Validator, REPORT), ("sarif", Draft4Validator, SARIF)]:
        cls.check_schema(schema)
        body = render(first, fmt)
        assert render(second, fmt) == body
        obj = json.loads(body)
        cls(schema).validate(obj)
        if fmt == "sarif":
            run = obj["runs"][0]
            assert run["invocations"][0]["executionSuccessful"]
            assert {r["ruleId"] for r in run["results"]} <= {r["id"] for r in run["tool"]["driver"]["rules"]}
            assert [r["partialFingerprints"]["cryptoshift/v1"] for r in run["results"]] == [
                f.fingerprint for f in first.findings]
            assert all("region" not in r["locations"][0]["physicalLocation"] for r in run["results"]
                       if r["ruleId"] in {"CS-019", "CS-020"})
        else:
            assert obj["summary"]["total_findings"] == len(obj["findings"])


def test_untrusted_labels():
    path = Path("x [link](x)|<b>&#10;") / "x\x1b[2J\u202e%.py"
    label = display_path(path)
    result = Scan(label, "baseline")
    result.findings.append(finding("002", label, "baseline", line=3, column=2))
    terminal = render(result)
    assert "\x1b" not in terminal and "\u202e" not in terminal
    md = render(result, "markdown")
    assert "[link](" not in md and "<b>" not in md and "&amp;" not in md
    obj = json.loads(render(result, "sarif"))
    loc = obj["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"].endswith("%1B%5B2J%E2%80%AE%25.py")
    assert loc["region"] == {"startLine": 3, "startColumn": 2}


def test_cli_threshold_and_filters(tmp_path, monkeypatch, capsys):
    call = lambda *args: cli(monkeypatch, capsys, "scan", tmp_path, "--format", "json", *args)
    rc, out, err = call()
    assert rc == 0 and not err and json.loads(out)["summary"]["complete"]
    (tmp_path / "a.py").write_text("import jwt\njwt.decode(t, options={'verify_signature':False})")
    rc, out, err = call("--confidence", "high")
    obj = json.loads(out)
    assert rc == 0 and not err and len(obj["findings"]) == 1 and obj["summary"]["total_findings"] == 2
    assert call("--fail-on", "high", "--severity", "critical")[0] == 1
    (tmp_path / "b.py").write_bytes(b"\0")
    rc, out, err = call("--fail-on", "high", "--verbose")
    assert rc == 2 and not json.loads(out)["summary"]["complete"] and "binary" in err
    rc, out, err = cli(monkeypatch, capsys, "scan", tmp_path / "absent", "--format", "sarif")
    sarif = json.loads(out)
    Draft4Validator(SARIF).validate(sarif)
    assert rc == 2 and not sarif["runs"][0]["invocations"][0]["executionSuccessful"]


def test_cli_output_and_own_reports(tmp_path, monkeypatch, capsys):
    outpath = tmp_path / "custom.json"
    rc, out, err = cli(monkeypatch, capsys, "scan", tmp_path, "--format", "json", "--output", outpath)
    assert rc == 0 and not out and not err
    before = outpath.read_bytes()
    assert scan(tmp_path).skips["generated report"] == 1
    assert cli(monkeypatch, capsys, "scan", tmp_path, "--output", outpath)[0] == 2
    assert outpath.read_bytes() == before
    assert cli(monkeypatch, capsys, "rules")[1].count("CS-") >= 24
    assert cli(monkeypatch, capsys, "--version")[1].strip() == f"CryptoShift {__version__}"
