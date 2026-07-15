# analisis_app_escritorio.py — Analizador estático de apps de escritorio

Herramienta de **triage estático** para auditoría interna de builds de escritorio.
Recorre un directorio (el paquete/instalación de una app) y produce un reporte con
hallazgos **priorizados por severidad**, evidencia y recomendaciones, más un
inventario técnico con hashes para trazabilidad.

> Es la primera pasada (estática). El análisis **dinámico** (tráfico, memoria,
> DLL hijacking en ejecución, permisos, etc.) se cubre en
> [`GUIA_ANALISIS_APPS_ESCRITORIO.md`](GUIA_ANALISIS_APPS_ESCRITORIO.md).

## Qué detecta

| Plataforma | Detecciones |
|---|---|
| **Windows .NET / PE nativo** | Firma Authenticode embebida, .NET/CLR, arquitectura, timestamp, mitigaciones (ASLR/DEP/CFG), imports sensibles, entropía (packing) |
| **Config .NET** (`.config`/`.xml`) | Connection strings con credenciales, `debug="true"`, `customErrors="Off"` |
| **Secretos** (archivos de texto) | Contraseñas, API keys, tokens, JWT, claves privadas, AWS keys, URIs con credenciales |
| **Python compilado** | PyInstaller / py2exe / Nuitka, `.pyc` |
| **Electron** | `app.asar`, `nodeIntegration` |
| **Java** | `.jar` / `.class` |
| **Build hygiene** | `.pdb`/`.map`/símbolos, binarios `*.vshost.*` que no deberían distribuirse |

## Instalación

```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt      # Linux / WSL
# .\venv\Scripts\pip install -r requirements.txt  # Windows PowerShell
```

Sin dependencias también corre (solo stdlib), pero omite el análisis PE profundo y el PDF.

## Uso

```bash
# Básico (JSON + Markdown en el directorio actual)
python3 analisis_app_escritorio.py "C:\ruta\al\build"

# Todos los formatos, en carpeta de salida propia
python3 analisis_app_escritorio.py ./build --out ./reportes --formats json md xml pdf

# Solo hallazgos medium o superior (para consolidar el reporte al dev)
python3 analisis_app_escritorio.py ./build --min-severity medium

# Sin escaneo de secretos (builds muy grandes)
python3 analisis_app_escritorio.py ./build --no-secrets
```

### Opciones

| Opción | Descripción |
|---|---|
| `directorio` | Directorio del build a analizar (si se omite, lo pregunta). |
| `--out DIR` | Carpeta de salida de reportes (def. `.`). |
| `--formats ...` | `json`, `md`, `xml`, `pdf` (def. `json md`). |
| `--min-severity` | `info`\|`low`\|`medium`\|`high`\|`critical` (def. `info`). |
| `--no-secrets` | Desactiva el escaneo de secretos. |
| `--name` | Nombre base de los archivos de reporte. |

## Salidas

- **`.json`** — machine-readable; ideal para filtrar (`jq`), comparar entre versiones o alimentar otro proceso.
- **`.md`** — legible; hallazgos ordenados por severidad + inventario técnico.
- **`.xml`** — compatibilidad con el flujo anterior.
- **`.pdf`** — reporte imprimible (requiere `reportlab`).

## Flujo sugerido para el analista

1. Corre la herramienta sobre el build → obtén `reporte_analisis.json` + `.md`.
2. Tría en el `.md` de arriba hacia abajo (CRITICAL → INFO).
3. Valida los hallazgos automáticos (ver la guía: control de falsos positivos, firma por catálogo, etc.).
4. Complementa con la fase dinámica de la guía.
5. Consolida lo confirmado en el reporte al desarrollador (usa `--min-severity medium` para el resumen ejecutivo).

## Limitaciones (léelas)

- **Firma:** solo detecta firma Authenticode **embebida**. No valida la cadena de confianza ni ve firma por **catálogo** (`.cat`). Confirma en Windows con `Get-AuthenticodeSignature`.
- **Secretos:** heurística por regex → puede haber **falsos positivos y negativos**. Es un punto de partida, no un veredicto.
- **No desempaqueta** automáticamente asar/PyInstaller/jar: señala que hay que hacerlo y cómo (ver guía).
- Es **estática**: no observa comportamiento en ejecución.
