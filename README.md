# ATT&CK Coverage Map

![CI](https://github.com/Maazi11/attack-coverage-map/actions/workflows/ci.yml/badge.svg)

Which MITRE ATT&CK techniques does my detection portfolio actually cover, and where are the gaps?

This tool reads the detection content of my six security repositories (YAML rules, Sigma rules, KQL hunts and Python detectors), extracts every technique mapping together with the rule that makes it, and builds:

- an **ATT&CK Navigator layer** (`navigator-layer.json`, format 4.5) you can open in the [Navigator](https://mitre-attack.github.io/attack-navigator/)
- an **HTML heatmap** by tactic and a repository × tactic matrix
- a **Markdown table** with every technique and the exact detections behind it
- a **gap list** that drives the next lab projects

![Coverage by tactic](screenshots/coverage-by-tactic.png)

## Current result

**40 techniques** (32 parent techniques) from **53 detections** in **6 repositories**, covering **13 of 14 tactics**. 14 techniques are covered by more than one repository.

![Repositories by tactic](screenshots/repos-by-tactic.png)

What the matrix shows:
- **Defense Evasion** is the deepest column, mostly from Sigma rules (obfuscated PowerShell, event log clearing, rundll32, disabling security tools).
- **Collection** has no coverage at all, and **Lateral Movement** has only RDP. Both need endpoint and Active Directory telemetry that my current lab data doesn't have.
- The planned gaps (Kerberoasting T1558.003, Pass-the-Hash T1550.002, SMB admin shares T1021.002, WMI T1047, services, Run keys and others) are what the upcoming Wazuh + Active Directory lab is for.

## How mappings are found

| Repository | What is scanned | Parser |
|---|---|---|
| [auth-log-attack-detector](https://github.com/Maazi11/auth-log-attack-detector) | `rules/*.yaml` → `mitre:` per rule | `auth-yaml` |
| [sigma-detection-ir-lab](https://github.com/Maazi11/sigma-detection-ir-lab) | `rules/*.yml` → `attack.tXXXX` tags | `sigma` |
| [kql-threat-hunting](https://github.com/Maazi11/kql-threat-hunting) | `hunts/*.kql` → `// attack:` header | `kql` |
| [phishing-email-analyzer](https://github.com/Maazi11/phishing-email-analyzer) | `checks.py` → technique lists on each finding | `python` |
| [network-traffic-analyzer](https://github.com/Maazi11/network-traffic-analyzer) | `analysis.py` → technique lists on each finding | `python` |
| [ioc-enrichment-dashboard](https://github.com/Maazi11/ioc-enrichment-dashboard) | feed category → technique tables | `python`, marked **enrichment** |

Choices that keep the number honest:
- Only detection logic is scanned, not documentation or name lookup tables. A technique mentioned in a README doesn't count.
- KQL hunts are read from their header only, so a string like `'T1111'` inside a query body is ignored.
- Enrichment mappings (an IOC feed saying "C2") are flagged separately from detections.
- Technique names and tactics come from a small hand-checked catalog. Unknown IDs are reported, never guessed.

## Run it

```bash
pip install -e ".[dev]"
# clone the six repos next to this one, then:
attackmap scan portfolio.yml          # → data/portfolio-snapshot.json
attackmap report --out reports        # → navigator-layer.json, coverage.md, coverage.html
pytest -v                             # 21 tests
```

The committed `data/portfolio-snapshot.json` lets `report` run without the other repos (that's what CI tests).

## Limits

- Coverage here means "a rule or hunt exists and is tested on lab data". It doesn't mean the technique is reliably detected in production.
- The catalog covers the techniques this portfolio uses plus planned gaps, not all of ATT&CK.
- Scores count repositories, not rule quality.

## License

MIT
