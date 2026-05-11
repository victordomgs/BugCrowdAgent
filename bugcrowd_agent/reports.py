"""Renderizado de reportes en Markdown formato Bugcrowd."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import __version__
from .tracker import Tracker

TEMPLATES_DIR = Path(__file__).parent / "templates"
REPORTS_DIR = Path(__file__).parent / "reports"


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(TEMPLATES_DIR),
        autoescape=select_autoescape(disabled_extensions=("md.j2",), default=False),
        trim_blocks=False,
        lstrip_blocks=False,
    )


def render_finding(tracker: Tracker, finding_id: int,
                   program_name: str = "NASA VDP",
                   out_dir: Path | None = None) -> Path:
    finding = tracker.get_finding(finding_id)
    if not finding:
        raise ValueError(f"Finding #{finding_id} no existe.")
    evidence = tracker.list_evidence(finding_id)

    env = _env()
    tpl = env.get_template("report.md.j2")
    rendered = tpl.render(
        finding=finding,
        evidence=evidence,
        program_name=program_name,
        version=__version__,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )

    out_dir = out_dir or REPORTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = _slugify(finding["title"])
    fname = f"finding_{finding_id:04d}_{slug}.md"
    path = out_dir / fname
    path.write_text(rendered, encoding="utf-8")
    return path


def _slugify(text: str, maxlen: int = 60) -> str:
    keep = []
    for ch in text.lower():
        if ch.isalnum():
            keep.append(ch)
        elif ch in " -_":
            keep.append("-")
    slug = "".join(keep).strip("-")
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug[:maxlen] or "report"
