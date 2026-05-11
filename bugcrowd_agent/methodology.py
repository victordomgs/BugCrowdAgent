"""Carga de checklists de metodología y mapeo a VRT."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CHECKLISTS = Path(__file__).parent / "data" / "checklists.yaml"
DEFAULT_VRT = Path(__file__).parent / "data" / "vrt.yaml"


@dataclass
class VRT:
    raw: dict
    categories: list[dict[str, Any]]

    @classmethod
    def load(cls, path: Path | str | None = None) -> "VRT":
        p = Path(path) if path else DEFAULT_VRT
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        return cls(raw=data, categories=list(data.get("categories", [])))

    def find(self, query: str) -> list[dict[str, Any]]:
        q = query.lower().strip()
        return [c for c in self.categories
                if q in c["id"].lower() or q in c["name"].lower()]

    def by_id(self, vrt_id: str) -> dict[str, Any] | None:
        for c in self.categories:
            if c["id"] == vrt_id:
                return c
        return None

    def cvss_hint(self, priority: str) -> dict[str, str] | None:
        return self.raw.get("cvss_hints", {}).get(priority)


@dataclass
class Methodology:
    raw: dict

    @classmethod
    def load(cls, path: Path | str | None = None) -> "Methodology":
        p = Path(path) if path else DEFAULT_CHECKLISTS
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        return cls(raw=data)

    def items_for(self, category: str) -> list[str]:
        """Devuelve TODOS los items de una categoría (aplanado, sin subcategorías)."""
        block = self.raw.get(category)
        if block is None:
            return []
        if isinstance(block, list):
            return list(block)
        # dict de subcategorías -> aplanar
        items: list[str] = []
        for sub, vals in block.items():
            for v in vals:
                items.append(f"[{sub}] {v}")
        return items

    def categories(self) -> list[str]:
        return list(self.raw.keys())
