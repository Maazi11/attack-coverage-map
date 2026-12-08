"""attackmap scan | report"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .coverage import build, load_snapshot, save_snapshot, summary
from .navigator import to_json
from .report import to_html, to_markdown
from .scan import load_portfolio, scan_repo


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # legacy Windows consoles (cp1252/cp437) can't print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="attackmap", description="ATT&CK coverage across detection repositories.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan local repo checkouts listed in a portfolio config into a snapshot")
    s.add_argument("config", type=Path)
    s.add_argument("--snapshot", type=Path, default=Path("data/portfolio-snapshot.json"))
    r = sub.add_parser("report", help="build Navigator layer + Markdown + HTML from a snapshot")
    r.add_argument("--snapshot", type=Path, default=Path("data/portfolio-snapshot.json"))
    r.add_argument("--out", type=Path, default=Path("reports"))
    args = ap.parse_args(argv)
    try:
        if args.cmd == "scan":
            hits = []
            for name, root, specs in load_portfolio(args.config):
                if not root.exists():
                    raise FileNotFoundError(f"{name}: checkout not found at {root}")
                repo_hits = scan_repo(name, root, specs)
                print(f"{name:<28} {len({h.technique for h in repo_hits}):>3} techniques  {len(repo_hits):>3} mappings")
                hits += repo_hits
            args.snapshot.parent.mkdir(parents=True, exist_ok=True)
            save_snapshot(hits, args.snapshot)
            print(f"wrote {args.snapshot} ({len(hits)} mappings)")
            return 0
        cov = build(load_snapshot(args.snapshot))
        args.out.mkdir(parents=True, exist_ok=True)
        for name, text in [("navigator-layer.json", to_json(cov)), ("coverage.md", to_markdown(cov)),
                           ("coverage.html", to_html(cov))]:
            (args.out / name).write_text(text, encoding="utf-8")
            print(f"wrote {args.out / name}")
        s = summary(cov)
        print(f"{s['techniques']} techniques, {s['detections']} detections, {s['repos']} repos, "
              f"{s['tactics_covered']}/{s['tactics_total']} tactics")
        return 0
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
