# BugCrowdAgent

Asistente local en Python para investigación de vulnerabilidades en programas Bugcrowd, configurado por defecto para el **NASA Vulnerability Disclosure Program**.

> **Aviso ético**: este agente está pensado para investigación autorizada en VDPs/Bug Bounty. NO automatiza explotación. Antes de testear, lee siempre el scope vigente en Bugcrowd y respeta las reglas del programa (prohibido DoS, scanning agresivo, exfiltración de datos, etc.).

## Qué hace

Tres módulos integrados en un único CLI:

1. **Scope tracker** — valida si un host está in-scope, lista reglas y áreas de interés.
2. **Metodología guiada** — checklists OWASP/WSTG por tipo de asset (web, API, mobile, DNS), con seguimiento de cobertura por target.
3. **Generador de reportes** — exporta findings a Markdown en el formato esperado por Bugcrowd (título, VRT, CVSS, summary, impact, repro, remediation, refs).

Todo se persiste en una BD SQLite local (`bugcrowd_agent/data/tracker.db`).

## Instalación

```bash
cd BugCrowdAgent
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Workflow típico

```bash
# 1) Ver el scope cargado y validar un host concreto
python -m bugcrowd_agent scope show
python -m bugcrowd_agent scope check api.nasa.gov
python -m bugcrowd_agent scope rules

# 2) Registrar un asset que vas a investigar
python -m bugcrowd_agent asset add api.nasa.gov --kind api --tag json --tag oauth
python -m bugcrowd_agent asset list

# 3) Sembrar checklist de metodología (web/api/mobile/dns_infra)
python -m bugcrowd_agent method seed 1 --category api --category web_application
python -m bugcrowd_agent method list 1
python -m bugcrowd_agent method set 3 --status done --notes "Sin SSRF en /preview"
python -m bugcrowd_agent method coverage 1

# 4) Buscar categoría VRT antes de crear el finding
python -m bugcrowd_agent vrt search ssrf
python -m bugcrowd_agent vrt show server_side_injection.ssrf.internal_low_impact

# 5) Crear un finding (todos los campos editables luego con `finding set`)
python -m bugcrowd_agent finding new \
    --asset-id 1 \
    --title "SSRF in /api/preview via url param" \
    --vrt-id server_side_injection.ssrf.internal_low_impact \
    --priority P2 \
    --cvss-score 7.5 \
    --summary "El parámetro 'url' del endpoint /api/preview no valida destino..." \
    --impact "Posible acceso a metadata de IMDS y servicios internos."

# 6) Adjuntar evidencias (request, response, screenshot path o nota)
python -m bugcrowd_agent finding evidence 1 --kind request --text "GET /api/preview?url=http://169.254.169.254/..."
python -m bugcrowd_agent finding evidence 1 --kind screenshot --file ./shots/ssrf-1.png

# 7) Generar el reporte Markdown listo para Bugcrowd
python -m bugcrowd_agent report 1
# → bugcrowd_agent/reports/finding_0001_ssrf-in-api-preview-via-url-param.md
```

## Estructura

```
BugCrowdAgent/
├── README.md
├── requirements.txt
└── bugcrowd_agent/
    ├── __init__.py
    ├── __main__.py
    ├── cli.py             # Comandos Click
    ├── scope.py           # Carga scope_nasa.yaml + matching de hosts
    ├── tracker.py         # SQLite: assets, findings, evidence, metodología
    ├── methodology.py     # Carga checklists.yaml y VRT
    ├── reports.py         # Render Jinja2 → Markdown
    ├── data/
    │   ├── scope_nasa.yaml     # Scope, reglas, exclusiones, focus areas
    │   ├── vrt.yaml            # Bugcrowd VRT (subset operativo) + CVSS hints
    │   ├── checklists.yaml     # Metodología por tipo de asset
    │   └── tracker.db          # (se crea al primer uso)
    ├── templates/
    │   └── report.md.j2        # Plantilla del reporte
    └── reports/                # Salida de reportes generados
```

## Estados de un finding

`draft → validated → reported → (accepted | duplicate | na | resolved)`

Modifícalos con `finding set <id> --status …`.

## Personalización

- **Otro programa**: copia `scope_nasa.yaml`, edítalo y pásalo con `--scope-file ruta.yaml`.
- **Más checklists**: añade categorías a `checklists.yaml` (formato libre: lista o dict de subcategorías).
- **Plantilla del reporte**: edita `templates/report.md.j2` para añadir secciones que tu programa requiera (CVSSv4, MITRE ATT&CK, etc.).

## Lo que NO hace este agente (por diseño)

- No envía requests al objetivo. Cualquier prueba la haces tú con tus herramientas (Burp, curl, etc.) y registras manualmente.
- No automatiza explotación.
- No infringe las reglas del VDP — si intentas registrar un host out-of-scope, te bloquea (puedes saltarlo con `--force` bajo tu responsabilidad).

## Reglas resumidas del NASA VDP

- Sólo `*.nasa.gov` (consulta la página oficial para la lista vigente).
- Prohibido: DoS, scanners pesados, social engineering, modificación de datos, acceso a cuentas ajenas.
- Si encuentras algo: para de inmediato, documenta sin escalar, y reporta.
- Es un **VDP**, no un bounty: recompensa = reconocimiento (Hall of Fame).
