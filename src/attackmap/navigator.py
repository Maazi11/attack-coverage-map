"""Export coverage as an ATT&CK Navigator layer (format 4.5)."""
from __future__ import annotations

import json

from .coverage import TechniqueCoverage


def layer(cov: dict[str, TechniqueCoverage], name: str = "Maaz portfolio detection coverage") -> dict:
    max_score = max((c.score for c in cov.values()), default=1)
    return {
        "name": name,
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques mapped by detection rules, hunts and detectors across the portfolio repositories. "
                       "Score = number of repositories that cover the technique.",
        "sorting": 3,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": [{
            "techniqueID": c.technique,
            "score": c.score,
            "comment": "; ".join(c.detections)[:1000],
            "enabled": True,
            "showSubtechniques": True,
        } for c in cov.values()],
        "gradient": {"colors": ["#dbeafe", "#1d4ed8"], "minValue": 0, "maxValue": max_score},
        "legendItems": [{"label": "covered by 1 repo", "color": "#dbeafe"},
                        {"label": f"covered by {max_score} repos", "color": "#1d4ed8"}],
    }


def to_json(cov: dict[str, TechniqueCoverage]) -> str:
    return json.dumps(layer(cov), indent=2)
