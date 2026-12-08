import json

from attackmap import catalog
from attackmap.coverage import (build, by_tactic, gaps, load_snapshot, repo_tactic_matrix, save_snapshot, summary,
                                unknown_ids)
from attackmap.navigator import layer
from attackmap.report import to_html, to_markdown
from attackmap.scan import Hit, load_portfolio, scan_repo

from conftest import ROOT


def hits_from(cfg):
    return [h for n, r, s in load_portfolio(cfg) for h in scan_repo(n, r, s)]


def test_build_counts_repos_per_technique(mini_portfolio):
    cov = build(hits_from(mini_portfolio))
    assert cov["T1078"].repos == ["authrepo", "sigmarepo"] and cov["T1078"].score == 2
    assert cov["T1105"].enrichment_only is True
    assert cov["T1003.001"].name == "OS Credential Dumping: LSASS Memory"
    assert cov["T1078"].tactics == ("defense-evasion", "persistence", "privilege-escalation", "initial-access")


def test_tactic_rollup_and_matrix(mini_portfolio):
    cov = build(hits_from(mini_portfolio))
    tac = by_tactic(cov)
    assert {c.technique for c in tac["credential-access"]} == {"T1110", "T1110.001", "T1003.001"}
    assert tac["credential-access"][0].technique in {"T1110", "T1110.001", "T1003.001"}
    assert tac["collection"] == []
    repos, m = repo_tactic_matrix(cov)
    assert m["authrepo"]["credential-access"] == 2 and m["kqlrepo"]["execution"] == 1


def test_summary_and_gaps(mini_portfolio):
    cov = build(hits_from(mini_portfolio))
    s = summary(cov)
    assert s["repos"] == 4 and s["tactics_total"] == 14 and s["multi_repo"] == 1  # only T1078 is in two repos
    assert "T1558.003" in gaps(cov)


def test_parent_covers_gap():
    cov = build([Hit("r", "T1053.005", "x", "d", "detection")])
    assert "T1053.005" not in gaps(cov)


def test_unknown_ids_are_reported_not_guessed():
    cov = build([Hit("r", "T1999", "x", "d", "detection")])
    assert unknown_ids(cov) == ["T1999"] and cov["T1999"].tactics == ()


def test_catalog_is_well_formed():
    valid = {t for t, _ in catalog.TACTICS}
    for tid, (name, tacs) in catalog.TECHNIQUES.items():
        assert tid.startswith("T") and name and tacs and set(tacs) <= valid, tid
        if "." in tid and tid.split(".")[0] in catalog.TECHNIQUES:
            assert name.startswith(catalog.TECHNIQUES[tid.split(".")[0]][0].split(":")[0]), tid
    assert set(catalog.PRIORITY_GAPS) <= set(catalog.TECHNIQUES)


def test_snapshot_roundtrip(tmp_path, mini_portfolio):
    hits = hits_from(mini_portfolio)
    p = tmp_path / "s.json"
    save_snapshot(hits, p)
    assert load_snapshot(p) == hits


def test_navigator_layer_format(mini_portfolio):
    lay = layer(build(hits_from(mini_portfolio)))
    assert lay["versions"]["layer"] == "4.5" and lay["domain"] == "enterprise-attack"
    t = {x["techniqueID"]: x for x in lay["techniques"]}
    assert t["T1078"]["score"] == 2 and "authrepo: AUTH-003" in t["T1078"]["comment"]
    assert lay["gradient"]["maxValue"] == 2
    json.dumps(lay)


def test_reports_render_and_escape():
    cov = build([Hit("<script>x</script>", "T1105", "a", "<img src=x onerror=1>", "detection")])
    html = to_html(cov)
    assert "<script>x</script>" not in html and "&lt;script&gt;" in html and "<img src=x" not in html
    assert "| T1105 | Ingress Tool Transfer |" in to_markdown(cov)


def test_committed_snapshot_matches_portfolio_claims():
    cov = build(load_snapshot(ROOT / "data" / "portfolio-snapshot.json"))
    s = summary(cov)
    assert s["repos"] == 6 and s["techniques"] >= 35 and s["tactics_covered"] >= 12
    assert unknown_ids(cov) == []
    assert "T1003.001" in cov and set(cov["T1003.001"].repos) >= {"sigma-detection-ir-lab", "kql-threat-hunting"}
