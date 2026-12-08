"""Markdown and HTML coverage reports."""
from __future__ import annotations

from datetime import datetime, timezone

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__, catalog
from .coverage import TechniqueCoverage, by_tactic, gaps, repo_tactic_matrix, summary, unknown_ids


def to_markdown(cov: dict[str, TechniqueCoverage]) -> str:
    s = summary(cov)
    lines = [
        "# ATT&CK coverage across the portfolio", "",
        f"**{s['techniques']} techniques** ({s['parent_techniques']} parent techniques) from **{s['detections']} detections** "
        f"in **{s['repos']} repositories**, covering {s['tactics_covered']} of {s['tactics_total']} tactics. "
        f"{s['multi_repo']} techniques are covered by more than one repository.", "",
        "| Technique | Name | Tactics | Repos | Detections |", "|---|---|---|---|---|",
    ]
    for c in cov.values():
        flag = " (enrichment only)" if c.enrichment_only else ""
        lines.append(f"| {c.technique} | {c.name} | {', '.join(c.tactics)} | {c.score} | {'; '.join(c.detections)}{flag} |")
    g = gaps(cov)
    lines += ["", "## Planned gaps (next lab projects)", ""] + [f"- {t} {catalog.name(t)}" for t in g]
    u = unknown_ids(cov)
    if u:
        lines += ["", "## IDs not in the local catalog (check them)", ""] + [f"- {t}" for t in u]
    return "\n".join(lines) + "\n"


def to_html(cov: dict[str, TechniqueCoverage]) -> str:
    env = Environment(loader=PackageLoader("attackmap", "templates"), autoescape=select_autoescape(["html", "j2"]))
    repos, matrix = repo_tactic_matrix(cov)
    return env.get_template("coverage.html.j2").render(
        cov=cov, summary=summary(cov), tactics=catalog.TACTICS, by_tactic=by_tactic(cov), repos=repos,
        matrix=matrix, gaps=[(t, catalog.name(t), catalog.tactics(t)) for t in gaps(cov)], unknown=unknown_ids(cov),
        version=__version__, generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        max_score=max((c.score for c in cov.values()), default=1),
    )
