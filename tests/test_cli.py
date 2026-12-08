import json

from attackmap.cli import main

from conftest import ROOT


def test_cli_scan_and_report(mini_portfolio, tmp_path, capsys):
    snap = tmp_path / "snap.json"
    assert main(["scan", str(mini_portfolio), "--snapshot", str(snap)]) == 0
    assert main(["report", "--snapshot", str(snap), "--out", str(tmp_path / "out")]) == 0
    out = capsys.readouterr().out
    assert "authrepo" in out and "4 repos" in out
    lay = json.loads((tmp_path / "out" / "navigator-layer.json").read_text(encoding="utf-8"))
    assert lay["techniques"]
    assert (tmp_path / "out" / "coverage.html").read_text(encoding="utf-8").startswith("<!doctype html>")


def test_cli_report_from_committed_snapshot(tmp_path):
    assert main(["report", "--snapshot", str(ROOT / "data" / "portfolio-snapshot.json"), "--out", str(tmp_path)]) == 0


def test_cli_missing_checkout_is_an_error(tmp_path, capsys):
    cfg = tmp_path / "p.yml"
    cfg.write_text("repos:\n  - {name: x, path: ./nope, sources: [{glob: '*.y', parser: sigma}]}\n", encoding="utf-8")
    assert main(["scan", str(cfg)]) == 2
    assert "checkout not found" in capsys.readouterr().err
