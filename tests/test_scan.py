import pytest

from attackmap.scan import (load_portfolio, parse_auth_yaml, parse_kql, parse_python, parse_sigma, scan_repo,
                            SourceSpec)


def test_auth_yaml_reads_mitre_lists_and_skips_junk():
    text = "rules:\n  - id: A1\n    mitre: [T1110.001, t1078]\n  - id: A2\n    mitre: [nope]\n  - id: A3\n"
    assert parse_auth_yaml(text) == [("A1", "T1110.001"), ("A1", "T1078")]


def test_sigma_reads_only_attack_technique_tags():
    text = "title: X\ntags:\n  - attack.execution\n  - attack.t1059.001\n  - attack.T1027\n  - car.2013\n"
    assert parse_sigma(text) == [("X", "T1059.001"), ("X", "T1027")]


def test_kql_reads_header_not_query_body():
    text = "// id: H09\n// attack: T1053.005\nT | where x == 'T1111'\n"
    assert parse_kql(text) == [("H09", "T1053.005")]


def test_python_labels_from_finding_id_mapping_key_and_fstring():
    text = ('f = Finding("NET-SCAN", "x", ["T1046"])\n'
            'MAP = {"c2": ["T1071.001"], "phishing": ["T1566.002"]}\n'
            'g = Finding(f"URL-{k}", "y",\n    ["T1204.002"])\n'
            'z = call(["T1105"])\n')
    assert parse_python(text) == [("NET-SCAN", "T1046"), ("c2", "T1071.001"), ("phishing", "T1566.002"),
                                  ("URL-*", "T1204.002"), ("URL-*", "T1105")]


def test_python_falls_back_to_line_number():
    assert parse_python('x = 1\n\n\n\n\n\n\n\n\n\ny = ["T1105"]\n') == [("line 11", "T1105")]


def test_scan_portfolio_and_kinds(mini_portfolio):
    repos = load_portfolio(mini_portfolio)
    assert [r[0] for r in repos] == ["authrepo", "sigmarepo", "kqlrepo", "pyrepo"]
    hits = [h for name, root, specs in repos for h in scan_repo(name, root, specs)]
    assert {h.technique for h in hits} >= {"T1110.001", "T1110", "T1078", "T1003.001", "T1059.001", "T1027",
                                         "T1071.001", "T1595.001", "T1566.002", "T1105"}
    assert "T9999" not in {h.technique for h in hits}
    assert {h.kind for h in hits if h.repo == "pyrepo"} == {"enrichment"}
    assert all(not h.source.startswith("/") for h in hits)


def test_unknown_parser_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="unknown parser"):
        scan_repo("x", tmp_path, [SourceSpec("*.txt", "regex")])


def test_exclude_patterns(tmp_path):
    (tmp_path / "a.py").write_text('x = ["T1105"]\n', encoding="utf-8")
    (tmp_path / "report.py").write_text('x = ["T1046"]\n', encoding="utf-8")
    hits = scan_repo("r", tmp_path, [SourceSpec("*.py", "python", exclude=("report.py",))])
    assert {h.technique for h in hits} == {"T1105"}
