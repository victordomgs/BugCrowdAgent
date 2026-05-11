"""CLI principal (Click)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlparse

import click
from rich.console import Console
from rich.table import Table

from .methodology import Methodology, VRT
from .reports import render_finding
from .scope import Scope
from .tracker import Tracker

console = Console()


def _tracker(ctx: click.Context) -> Tracker:
    return ctx.obj["tracker"]


def _scope(ctx: click.Context) -> Scope:
    return ctx.obj["scope"]


@click.group(help="BugCrowdAgent — asistente para investigación en VDPs (NASA por defecto).")
@click.option("--db", type=click.Path(), default=None, help="Ruta a la BD SQLite.")
@click.option("--scope-file", type=click.Path(exists=True), default=None,
              help="Override del fichero de scope YAML.")
@click.pass_context
def cli(ctx: click.Context, db: str | None, scope_file: str | None) -> None:
    ctx.ensure_object(dict)
    ctx.obj["tracker"] = Tracker(db)
    ctx.obj["scope"] = Scope.load(scope_file)


# ---------- scope ---------------------------------------------------------
@cli.group(help="Consultar el scope del programa.")
def scope() -> None: ...


@scope.command("show")
@click.pass_context
def scope_show(ctx: click.Context) -> None:
    console.print(_scope(ctx).summary())


@scope.command("check")
@click.argument("host_or_url")
@click.pass_context
def scope_check(ctx: click.Context, host_or_url: str) -> None:
    ok, reason = _scope(ctx).host_in_scope(host_or_url)
    color = "green" if ok else "red"
    label = "IN-SCOPE" if ok else "OUT-OF-SCOPE"
    console.print(f"[bold {color}]{label}[/]  →  {reason}")


@scope.command("rules")
@click.pass_context
def scope_rules(ctx: click.Context) -> None:
    s = _scope(ctx)
    console.rule("Reglas del programa")
    for section, items in s.raw.get("rules", {}).items():
        console.print(f"[bold]{section}[/]")
        for it in items:
            console.print(f"  • {it}")
    console.rule("Findings excluidos")
    for f in s.excluded_findings:
        console.print(f"  ✗ {f}")
    console.rule("Áreas de interés")
    for f in s.focus_areas:
        console.print(f"  → {f}")


# ---------- asset ---------------------------------------------------------
@cli.group(help="Gestionar assets descubiertos.")
def asset() -> None: ...


@asset.command("add")
@click.argument("host")
@click.option("--kind", default="web", type=click.Choice(["web", "api", "mobile", "dns"]))
@click.option("--notes", default="")
@click.option("--tag", "tags", multiple=True)
@click.option("--force", is_flag=True, help="Añadir aunque esté out-of-scope.")
@click.pass_context
def asset_add(ctx: click.Context, host: str, kind: str, notes: str,
              tags: tuple[str, ...], force: bool) -> None:
    s = _scope(ctx)
    host_norm = urlparse(host).hostname or host
    ok, reason = s.host_in_scope(host_norm)
    if not ok and not force:
        console.print(f"[red]✗ {host_norm} está OUT-OF-SCOPE[/] ({reason}).")
        console.print("  Usa --force si quieres registrarlo de todas formas.")
        sys.exit(2)
    aid = _tracker(ctx).add_asset(host_norm, kind=kind, in_scope=ok,
                                   notes=notes, tags=list(tags))
    console.print(f"[green]✓[/] Asset registrado #{aid}: [cyan]{host_norm}[/] (in_scope={ok}).")


@asset.command("list")
@click.option("--in-scope/--all", default=False)
@click.pass_context
def asset_list(ctx: click.Context, in_scope: bool) -> None:
    rows = _tracker(ctx).list_assets(only_in_scope=in_scope)
    t = Table(title="Assets")
    for col in ("id", "host", "kind", "in_scope", "tags", "notes"):
        t.add_column(col)
    for r in rows:
        t.add_row(str(r["id"]), r["host"], r["kind"], str(bool(r["in_scope"])),
                  r["tags"] or "", (r["notes"] or "")[:40])
    console.print(t)


# ---------- vrt ----------------------------------------------------------
@cli.group(help="Consultar Bugcrowd VRT (Vulnerability Rating Taxonomy).")
def vrt() -> None: ...


@vrt.command("search")
@click.argument("query")
def vrt_search(query: str) -> None:
    v = VRT.load()
    results = v.find(query)
    if not results:
        console.print("[yellow]Sin resultados.[/]")
        return
    t = Table(title=f"VRT: '{query}'")
    t.add_column("ID")
    t.add_column("Nombre")
    t.add_column("Priority")
    for r in results:
        t.add_row(r["id"], r["name"], r["priority"])
    console.print(t)


@vrt.command("show")
@click.argument("vrt_id")
def vrt_show(vrt_id: str) -> None:
    v = VRT.load()
    c = v.by_id(vrt_id)
    if not c:
        console.print(f"[red]No existe VRT id '{vrt_id}'.[/]")
        sys.exit(1)
    console.print_json(json.dumps(c))
    hint = v.cvss_hint(c["priority"])
    if hint:
        console.print(f"\n[bold]CVSS hint para {c['priority']}:[/] range={hint['range']}")
        console.print(f"  ejemplo vector: {hint['example']}")


# ---------- finding -------------------------------------------------------
@cli.group(help="Gestionar findings (vulnerabilidades).")
def finding() -> None: ...


@finding.command("new")
@click.option("--asset-id", type=int, required=True)
@click.option("--title", required=True)
@click.option("--vrt-id", default=None)
@click.option("--priority", default=None, type=click.Choice(["P1", "P2", "P3", "P4", "P5"]))
@click.option("--cvss-vector", default=None)
@click.option("--cvss-score", default=None, type=float)
@click.option("--summary", default="")
@click.option("--impact", default="")
@click.option("--repro-steps", default="")
@click.option("--remediation", default="")
@click.option("--references", "references_text", default="")
@click.pass_context
def finding_new(ctx: click.Context, **kwargs) -> None:
    fid = _tracker(ctx).add_finding(**kwargs)
    console.print(f"[green]✓[/] Finding #{fid} creado en estado [yellow]draft[/].")


@finding.command("list")
@click.option("--status", default=None)
@click.pass_context
def finding_list(ctx: click.Context, status: str | None) -> None:
    rows = _tracker(ctx).list_findings(status=status)
    t = Table(title=f"Findings ({status or 'todos'})")
    for col in ("id", "priority", "status", "asset_host", "vrt_id", "title"):
        t.add_column(col)
    for r in rows:
        t.add_row(str(r["id"]), r["priority"] or "-", r["status"],
                  r["asset_host"] or "-", r["vrt_id"] or "-", r["title"])
    console.print(t)


@finding.command("show")
@click.argument("finding_id", type=int)
@click.pass_context
def finding_show(ctx: click.Context, finding_id: int) -> None:
    f = _tracker(ctx).get_finding(finding_id)
    if not f:
        console.print("[red]No existe.[/]")
        sys.exit(1)
    console.print_json(json.dumps(f, default=str))


@finding.command("set")
@click.argument("finding_id", type=int)
@click.option("--status", default=None,
              type=click.Choice(["draft", "validated", "reported", "accepted",
                                  "duplicate", "na", "resolved"]))
@click.option("--bugcrowd-url", default=None)
@click.option("--cvss-vector", default=None)
@click.option("--cvss-score", default=None, type=float)
@click.option("--priority", default=None, type=click.Choice(["P1", "P2", "P3", "P4", "P5"]))
@click.option("--vrt-id", default=None)
@click.pass_context
def finding_set(ctx: click.Context, finding_id: int, **fields) -> None:
    clean = {k: v for k, v in fields.items() if v is not None}
    if not clean:
        console.print("[yellow]Nada que actualizar.[/]")
        return
    _tracker(ctx).update_finding(finding_id, **clean)
    console.print(f"[green]✓[/] Finding #{finding_id} actualizado: {list(clean)}")


@finding.command("evidence")
@click.argument("finding_id", type=int)
@click.option("--kind", required=True,
              type=click.Choice(["request", "response", "screenshot", "note"]))
@click.option("--text", default=None)
@click.option("--file", "file_path", type=click.Path(exists=True), default=None)
@click.pass_context
def finding_evidence(ctx: click.Context, finding_id: int,
                     kind: str, text: str | None, file_path: str | None) -> None:
    if not text and not file_path:
        console.print("[red]Pasa --text o --file.[/]")
        sys.exit(1)
    payload = text if text else str(Path(file_path).resolve())
    eid = _tracker(ctx).add_evidence(finding_id, kind, payload)
    console.print(f"[green]✓[/] Evidencia #{eid} añadida a finding #{finding_id}.")


# ---------- method --------------------------------------------------------
@cli.group(help="Gestionar la metodología de testing por asset.")
def method() -> None: ...


@method.command("seed")
@click.argument("asset_id", type=int)
@click.option("--category", "categories", multiple=True, default=("web_application",))
@click.pass_context
def method_seed(ctx: click.Context, asset_id: int, categories: tuple[str, ...]) -> None:
    m = Methodology.load()
    total = 0
    for cat in categories:
        items = m.items_for(cat)
        if not items:
            console.print(f"[yellow]Categoría '{cat}' no tiene items.[/]")
            continue
        added = _tracker(ctx).seed_methodology(asset_id, cat, items)
        total += added
        console.print(f"  +{added} items de '{cat}' añadidos al asset #{asset_id}.")
    console.print(f"[green]✓[/] {total} items totales seedeados.")


@method.command("list")
@click.argument("asset_id", type=int)
@click.pass_context
def method_list(ctx: click.Context, asset_id: int) -> None:
    rows = _tracker(ctx).methodology_for_asset(asset_id)
    if not rows:
        console.print("[yellow]Sin checklist. Usa `method seed`.[/]")
        return
    t = Table(title=f"Checklist asset #{asset_id}")
    for col in ("id", "category", "status", "item", "notes"):
        t.add_column(col)
    for r in rows:
        t.add_row(str(r["id"]), r["category"], r["status"],
                  (r["item"] or "")[:80], (r["notes"] or "")[:40])
    console.print(t)


@method.command("set")
@click.argument("run_id", type=int)
@click.option("--status", required=True,
              type=click.Choice(["pending", "in_progress", "done", "na"]))
@click.option("--notes", default=None)
@click.pass_context
def method_set(ctx: click.Context, run_id: int, status: str, notes: str | None) -> None:
    _tracker(ctx).update_method_item(run_id, status, notes)
    console.print(f"[green]✓[/] Item #{run_id} → {status}.")


@method.command("coverage")
@click.argument("asset_id", type=int)
@click.pass_context
def method_coverage(ctx: click.Context, asset_id: int) -> None:
    cov = _tracker(ctx).methodology_coverage(asset_id)
    t = Table(title=f"Cobertura asset #{asset_id}")
    for col in ("categoría", "pending", "in_progress", "done", "na", "%done"):
        t.add_column(col)
    for cat, vals in cov.items():
        total = sum(vals.values()) or 1
        pct = 100 * vals.get("done", 0) / total
        t.add_row(cat, str(vals.get("pending", 0)), str(vals.get("in_progress", 0)),
                  str(vals.get("done", 0)), str(vals.get("na", 0)), f"{pct:.0f}%")
    console.print(t)


# ---------- report --------------------------------------------------------
@cli.command("report", help="Generar reporte Markdown de un finding.")
@click.argument("finding_id", type=int)
@click.option("--out-dir", type=click.Path(), default=None)
@click.pass_context
def report(ctx: click.Context, finding_id: int, out_dir: str | None) -> None:
    s = _scope(ctx)
    out = Path(out_dir) if out_dir else None
    path = render_finding(_tracker(ctx), finding_id,
                          program_name=s.program_name, out_dir=out)
    console.print(f"[green]✓[/] Reporte generado: [cyan]{path}[/]")


if __name__ == "__main__":
    cli()
