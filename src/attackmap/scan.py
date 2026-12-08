"""Extract ATT&CK technique IDs from detection content: YAML rule files, Sigma rules, KQL hunts
and Python detector code. Each hit records where it came from, so coverage can be audited."""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

TID = re.compile(r"\b[Tt](\d{4}(?:\.\d{3})?)\b")
LABEL = re.compile(r"""["']([A-Z]{2,}(?:-[A-Z0-9]+)+)["']|f["']([A-Z]{2,}-)\{""")


@dataclass(frozen=True)
class Hit:
    repo: str
    technique: str
    source: str       # file path relative to the repo
    detection: str    # rule / hunt / finding id
    kind: str         # "detection" or "enrichment"


@dataclass
class SourceSpec:
    glob: str
    parser: str               # auth-yaml | sigma | kql | python
    kind: str = "detection"
    exclude: tuple[str, ...] = ()


def _norm(t: str) -> str:
    return "T" + t


def parse_auth_yaml(text: str) -> list[tuple[str, str]]:
    doc = yaml.safe_load(text) or {}
    out = []
    for rule in doc.get("rules", []):
        for t in rule.get("mitre", []) or []:
            m = TID.fullmatch(str(t).strip())
            if m:
                out.append((rule.get("id", "?"), _norm(m.group(1))))
    return out


def parse_sigma(text: str) -> list[tuple[str, str]]:
    doc = yaml.safe_load(text) or {}
    rid = str(doc.get("title") or doc.get("id") or "?")
    out = []
    for tag in doc.get("tags", []) or []:
        m = re.fullmatch(r"attack\.t(\d{4}(?:\.\d{3})?)", str(tag).strip(), re.I)
        if m:
            out.append((rid, _norm(m.group(1))))
    return out


def parse_kql(text: str) -> list[tuple[str, str]]:
    hid, attack = "?", ""
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("//"):
            break
        key, _, value = s[2:].partition(":")
        if key.strip().lower() == "id":
            hid = value.strip()
        elif key.strip().lower() == "attack":
            attack = value
    return [(hid, _norm(m.group(1))) for m in TID.finditer(attack)]


def parse_python(text: str) -> list[tuple[str, str]]:
    """Technique IDs inside string literals; label = nearest preceding quoted finding id (e.g. "NET-BEACON")."""
    lines = text.splitlines()
    out = []
    for i, line in enumerate(lines):
        for m in re.finditer(r"""["'][Tt](\d{4}(?:\.\d{3})?)["']""", line):
            label = "?"
            keys = re.findall(r"""["']([\w-]+)["']\s*:\s*\[""", line[: m.start()])
            if keys:  # mapping table such as {"c2": ["T1071.001"]}
                out.append((keys[-1], _norm(m.group(1))))
                continue
            for j in range(i, max(-1, i - 8), -1):
                found = LABEL.findall(lines[j])
                if found:
                    plain, prefix = found[-1]
                    label = plain or prefix + "*"
                    break
            if label == "?":
                label = f"line {i + 1}"
            out.append((label, _norm(m.group(1))))
    return out


PARSERS = {"auth-yaml": parse_auth_yaml, "sigma": parse_sigma, "kql": parse_kql, "python": parse_python}


def scan_repo(name: str, root: Path, specs: list[SourceSpec]) -> list[Hit]:
    root = Path(root)
    hits: set[Hit] = set()
    for spec in specs:
        if spec.parser not in PARSERS:
            raise ValueError(f"{name}: unknown parser {spec.parser!r}")
        for path in sorted(root.glob(spec.glob)):
            rel = path.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, pat) for pat in spec.exclude):
                continue
            for detection, technique in PARSERS[spec.parser](path.read_text(encoding="utf-8")):
                hits.add(Hit(name, technique, rel, detection, spec.kind))
    return sorted(hits, key=lambda h: (h.technique, h.repo, h.source, h.detection))


def load_portfolio(config_path: Path) -> list[tuple[str, Path, list[SourceSpec]]]:
    cfg = yaml.safe_load(Path(config_path).read_text(encoding="utf-8"))
    base = Path(config_path).parent
    out = []
    for repo in cfg["repos"]:
        specs = [SourceSpec(s["glob"], s["parser"], s.get("kind", "detection"), tuple(s.get("exclude", [])))
                 for s in repo["sources"]]
        out.append((repo["name"], Path(os.path.normpath(os.path.abspath(base / repo["path"]))), specs))
    return out
