"""Carga y consulta del scope del programa (YAML)."""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

import yaml

DEFAULT_SCOPE_FILE = Path(__file__).parent / "data" / "scope_nasa.yaml"


@dataclass
class Scope:
    raw: dict
    program_name: str
    program_type: str
    in_scope_patterns: list[str] = field(default_factory=list)
    out_of_scope_patterns: list[str] = field(default_factory=list)
    excluded_findings: list[str] = field(default_factory=list)
    focus_areas: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path | str | None = None) -> "Scope":
        p = Path(path) if path else DEFAULT_SCOPE_FILE
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        prog = data.get("program", {})
        in_scope = [item["target"] for item in data.get("in_scope", []) if "target" in item]
        out_scope = list(data.get("out_of_scope", []))
        return cls(
            raw=data,
            program_name=prog.get("name", "Unknown"),
            program_type=prog.get("type", "VDP"),
            in_scope_patterns=in_scope,
            out_of_scope_patterns=out_scope,
            excluded_findings=list(data.get("excluded_findings", [])),
            focus_areas=list(data.get("focus_areas", [])),
        )

    # --- Consulta ----------------------------------------------------------
    def host_in_scope(self, host_or_url: str) -> tuple[bool, str]:
        """Devuelve (en_scope, motivo). No expande wildcards complejos: usa fnmatch."""
        host = self._normalize(host_or_url)
        # 1) Comprobar exclusiones explícitas
        for pat in self.out_of_scope_patterns:
            # pat puede ser texto libre; sólo casamos si parece un dominio.
            tokens = [t for t in pat.replace(",", " ").split() if "." in t]
            for t in tokens:
                if self._match(host, t):
                    return False, f"Match con out_of_scope: '{pat}'"
        # 2) Comprobar inclusiones
        for pat in self.in_scope_patterns:
            if self._match(host, pat):
                return True, f"Match con in_scope: '{pat}'"
        return False, "No coincide con ningún patrón in_scope."

    @staticmethod
    def _normalize(host_or_url: str) -> str:
        s = host_or_url.strip().lower()
        if "://" in s:
            s = urlparse(s).hostname or s
        return s

    @staticmethod
    def _match(host: str, pattern: str) -> bool:
        pat = pattern.lower().strip()
        # Aceptamos "*.nasa.gov" y "nasa.gov" como base.
        if pat.startswith("*."):
            base = pat[2:]
            return host == base or host.endswith("." + base)
        return fnmatch.fnmatch(host, pat)

    # --- Pretty ------------------------------------------------------------
    def summary(self) -> str:
        lines = [
            f"Programa: {self.program_name}",
            f"Tipo: {self.program_type}",
            f"In-scope ({len(self.in_scope_patterns)} patrones):",
        ]
        lines += [f"  • {p}" for p in self.in_scope_patterns]
        lines.append(f"Out-of-scope ({len(self.out_of_scope_patterns)} entradas):")
        lines += [f"  • {p}" for p in self.out_of_scope_patterns]
        return "\n".join(lines)
