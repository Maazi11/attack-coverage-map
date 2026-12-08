from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def mini_portfolio(tmp_path):
    """Three tiny fake repos in the same layout the real config expects."""
    (tmp_path / "authrepo" / "rules").mkdir(parents=True)
    (tmp_path / "authrepo" / "rules" / "r.yaml").write_text(
        "rules:\n  - id: AUTH-001\n    mitre: [T1110.001]\n  - id: AUTH-003\n    mitre: [T1110, T1078]\n"
        "  - id: AUTH-009\n    mitre: [notatechnique]\n", encoding="utf-8")
    (tmp_path / "sigmarepo" / "rules").mkdir(parents=True)
    (tmp_path / "sigmarepo" / "rules" / "a.yml").write_text(
        "title: LSASS access\ntags:\n  - attack.credential-access\n  - attack.t1003.001\n  - attack.T1078\n", encoding="utf-8")
    (tmp_path / "kqlrepo" / "hunts").mkdir(parents=True)
    (tmp_path / "kqlrepo" / "hunts" / "H01.kql").write_text(
        "// id: H01\n// title: x\n// attack: T1059.001, T1027\nDeviceProcessEvents\n| where X == 'T9999'\n", encoding="utf-8")
    (tmp_path / "pyrepo" / "src").mkdir(parents=True)
    (tmp_path / "pyrepo" / "src" / "det.py").write_text(
        'f = Finding("NET-BEACON", "x", ["T1071.001"])\n'
        'MAP = {"c2": ["T1071.001"], "scanner": ["T1595.001"]}\n'
        'g = Finding(f"URL-{k}", "y",\n    ["T1566.002"])\n'
        'h = something(["T1105"])\n', encoding="utf-8")
    (tmp_path / "acm").mkdir()
    cfg = tmp_path / "acm" / "portfolio.yml"
    cfg.write_text("""repos:
  - {name: authrepo, path: ../authrepo, sources: [{glob: "rules/*.yaml", parser: auth-yaml}]}
  - {name: sigmarepo, path: ../sigmarepo, sources: [{glob: "rules/*.yml", parser: sigma}]}
  - {name: kqlrepo, path: ../kqlrepo, sources: [{glob: "hunts/*.kql", parser: kql}]}
  - {name: pyrepo, path: ../pyrepo, sources: [{glob: "src/*.py", parser: python, kind: enrichment}]}
""", encoding="utf-8")
    return cfg
