"""Turn scan hits into coverage per technique, per tactic and per repository."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import catalog
from .scan import Hit


@dataclass
class TechniqueCoverage:
    technique: str
    name: str
    tactics: tuple[str, ...]
    repos: list[str] = field(default_factory=list)
    detections: list[str] = field(default_factory=list)
    enrichment_only: bool = False

    @property
    def score(self) -> int:
        return len(self.repos)


def build(hits: list[Hit]) -> dict[str, TechniqueCoverage]:
    cov: dict[str, TechniqueCoverage] = {}
    for h in hits:
        c = cov.setdefault(h.technique, TechniqueCoverage(h.technique, catalog.name(h.technique), catalog.tactics(h.technique)))
        if h.repo not in c.repos:
            c.repos.append(h.repo)
        label = f"{h.repo}: {h.detection}"
        if label not in c.detections:
            c.detections.append(label)
    for tid, c in cov.items():
        kinds = {h.kind for h in hits if h.technique == tid}
        c.enrichment_only = kinds == {"enrichment"}
        c.repos.sort()
    return dict(sorted(cov.items()))


def unknown_ids(cov: dict[str, TechniqueCoverage]) -> list[str]:
    return [t for t in cov if t not in catalog.TECHNIQUES]


def by_tactic(cov: dict[str, TechniqueCoverage]) -> dict[str, list[TechniqueCoverage]]:
    out: dict[str, list[TechniqueCoverage]] = {t: [] for t, _ in catalog.TACTICS}
    for c in cov.values():
        for t in c.tactics:
            out.setdefault(t, []).append(c)
    for t in out:
        out[t].sort(key=lambda c: (-c.score, c.technique))
    return out


def repo_tactic_matrix(cov: dict[str, TechniqueCoverage]) -> tuple[list[str], dict[str, dict[str, int]]]:
    repos = sorted({r for c in cov.values() for r in c.repos})
    m = {r: {t: 0 for t, _ in catalog.TACTICS} for r in repos}
    for c in cov.values():
        for r in c.repos:
            for t in c.tactics:
                m[r][t] += 1
    return repos, m


def gaps(cov: dict[str, TechniqueCoverage]) -> list[str]:
    covered = set(cov) | {catalog.parent(t) for t in cov}
    return [t for t in catalog.PRIORITY_GAPS if t not in covered]


def summary(cov: dict[str, TechniqueCoverage]) -> dict:
    tac = by_tactic(cov)
    return {
        "techniques": len(cov),
        "parent_techniques": len({catalog.parent(t) for t in cov}),
        "detections": len({d for c in cov.values() for d in c.detections}),
        "repos": len({r for c in cov.values() for r in c.repos}),
        "tactics_covered": sum(1 for t in tac.values() if t),
        "tactics_total": len(catalog.TACTICS),
        "multi_repo": sum(1 for c in cov.values() if c.score > 1),
    }


def save_snapshot(hits: list[Hit], path: Path) -> None:
    path.write_text(json.dumps([asdict(h) for h in hits], indent=1) + "\n", encoding="utf-8")


def load_snapshot(path: Path) -> list[Hit]:
    return [Hit(**d) for d in json.loads(Path(path).read_text(encoding="utf-8"))]
