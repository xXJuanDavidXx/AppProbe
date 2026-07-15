# Valoración de la herramienta `analisis_app_escritorio.py`

Documento de diagnóstico para auditoría interna. Evalúa el **estado original** de
la herramienta, describe las **mejoras aplicadas** (v2.0) y propone una **hoja de
ruta**.

---

## 1. Resumen ejecutivo

La herramienta original era un **prototipo funcional pero muy limitado**: un
escáner de directorios que revisaba firma digital de PE (presencia, no validez),
buscaba tres patrones de secretos por regex y volcaba todo a XML/PDF sin
priorización. Cubría una fracción pequeña del análisis estático y **nada** del
dinámico, y tenía defectos que la hacían frágil en uso real.

**Veredicto:** buena semilla, base conceptual correcta (recorrer el build y
señalar problemas), pero insuficiente como herramienta de auditoría. **Sí valía
la pena mejorarla** en lugar de descartarla — se reescribió a **v2.0** conservando
la idea y ampliando cobertura, robustez y utilidad para el triage.

---

## 2. Diagnóstico del original

### 2.1 Lo que hacía bien

- Idea correcta: recorrer un directorio y clasificar hallazgos por archivo.
- Cobertura de varios artefactos .NET (`.exe`, `.dll`, `.config`, `.pdb`, ClickOnce).
- Salida en dos formatos (XML/PDF) desde el inicio.

### 2.2 Limitaciones y defectos (por qué no bastaba)

| # | Problema | Impacto |
|---|---|---|
| 1 | **Se cae si falta `pefile`/`reportlab`** (import en el top-level) | La herramienta no arranca en un equipo sin las libs. Confirmado en este entorno. |
| 2 | **Firma = solo presencia del directorio de seguridad** | No valida cadena de confianza; y da **falso negativo** en binarios firmados por **catálogo** (típico en Windows). |
| 3 | **Sin severidad ni priorización** | Todo pesa igual; el analista no sabe por dónde empezar. |
| 4 | **Detección de secretos pobre y ruidosa** (3 regex, `.+` codicioso) | Muchos falsos positivos/negativos; sin evidencia útil (línea, valor enmascarado). |
| 5 | **Estado global (`resultados`)** | No se puede reusar como librería; efectos secundarios. |
| 6 | **`input()` obligatorio, sin CLI** | No automatizable; no encaja en un pipeline. |
| 7 | **Sin trazabilidad** | No calcula hashes; no se puede correlacionar entre versiones. |
| 8 | **Bug en filtrado de extensiones**: `os.path.splitext` nunca produce `.exe.config` | La rama de `.exe.config` era **código muerto**. |
| 9 | **Sin JSON** | Salida no filtrable/automatizable (clave para consolidar el reporte). |
| 10 | **Cobertura estrecha**: solo .NET/PE | Nada de Python compilado, Electron, Java, ni mitigaciones, imports o packing. |
| 11 | **Secretos enteros en el reporte** | El propio reporte se vuelve material sensible. |
| 12 | **PDF frágil** (sin control de salto de línea largo) | Texto cortado/desbordado. |

---

## 3. Mejoras aplicadas (v2.0)

### 3.1 Robustez y arquitectura

- **Dependencias opcionales**: el núcleo corre con solo stdlib; `pefile` y
  `reportlab` habilitan extras y su ausencia se avisa en vez de romper.
- **Modelo de datos tipado** (`Finding`, `FileReport`, `Severity`) sin estado
  global → reusable como librería y testeable.
- **CLI con `argparse`**: directorio, `--out`, `--formats`, `--min-severity`,
  `--no-secrets`, `--name`. Automatizable en pipeline.
- **Tolerancia a fallos**: un archivo ilegible no aborta el escaneo.

### 3.2 Cobertura de análisis

| Área | Original | v2.0 |
|---|---|---|
| Firma PE | Presencia | Presencia + aviso de catálogo/validación real |
| .NET / arquitectura / timestamp | No | Sí |
| Mitigaciones (ASLR/DEP/CFG) | No | Sí |
| Imports sensibles | No | Sí (informativo) |
| Entropía / packing | No | Sí |
| Secretos | 3 regex | 9+ reglas (AWS, JWT, claves privadas, URIs con credenciales…) con línea y valor enmascarado |
| Config .NET | Marcaba archivo | `debug=true`, `customErrors=Off`, connection strings con credenciales |
| Python compilado | No | PyInstaller / py2exe / Nuitka / `.pyc` |
| Electron | No | `app.asar`, `nodeIntegration` |
| Java | No | `.jar` / `.class` |
| Higiene de build | `.pdb`, vshost | `.pdb`/`.map`/`.ilk`/vshost, con recomendación |

### 3.3 Reporte y trazabilidad

- **Severidad** (INFO→CRITICAL) con hallazgos **ordenados** y **conteo por nivel**.
- **Evidencia** (línea, valor enmascarado) y **recomendación** en cada hallazgo.
- **SHA-256** de binarios para trazabilidad entre versiones.
- **JSON** (filtrable con `jq`) + **Markdown** (legible) + XML/PDF (compatibilidad).
- **Enmascarado de secretos** en el reporte (`redact`).
- `--min-severity` para generar el **resumen ejecutivo** al desarrollador.

### 3.4 Validación realizada

- Ejecutada contra un build de muestra (config con secretos, `.pdb`, marcador
  PyInstaller, `.jar`, clave privada) → 9 hallazgos correctamente clasificados.
- Ejecutada contra un **PE real de Windows** → arquitectura, mitigaciones,
  entropía y timestamp parseados correctamente; detectado (y explicado) el caso
  de firma por catálogo.

---

## 4. Limitaciones actuales (honestas)

- La detección de secretos sigue siendo **heurística** (regex): candidatos, no veredictos.
- **No desempaqueta** automáticamente asar/PyInstaller/jar/packers (los señala y guía).
- **No valida la cadena de confianza** de la firma ni ve firma por catálogo
  (requiere Windows / osslsigncode).
- Es **puramente estática**: no observa comportamiento (cubierto por la guía dinámica).
- No descompila código .NET/nativo (usa dnSpy/Ghidra según la guía).

---

## 5. Hoja de ruta propuesta (priorizada)

### Corto plazo (alto valor, bajo esfuerzo)
1. **Verificación real de firma** integrando `osslsigncode verify` (WSL) o
   `Get-AuthenticodeSignature` (Windows) y reportar firmante + validez de cadena.
2. **SCA de dependencias**: invocar `trivy fs`/`grype` sobre el build y mezclar sus
   hallazgos en el reporte (versiones vulnerables = de los hallazgos más valiosos).
3. **Reducir falsos positivos** de secretos: filtro por entropía del valor y
   lista de exclusión (placeholders, `example`, `changeme`).
4. **Baseline / diff entre versiones**: comparar dos reportes JSON y mostrar solo
   lo nuevo (acelera la reprueba).

### Medio plazo
5. **Desempaquetado asistido**: extraer `app.asar` y bundles PyInstaller y escanear
   el contenido recuperado (secretos en el JS/`.py`).
6. **Descompilación .NET headless** (ilspycmd) para escanear el código, no solo los `.config`.
7. **Salida SARIF** para integrarlo en CI y en visores estándar.
8. **Mapeo a CWE** en cada hallazgo (ya sugerido en la guía) para reportes formales.

### Largo plazo
9. Orquestar la **fase dinámica** (arranque en VM + captura ProcMon/red) de forma
   semiautomática.
10. Reglas por perfil de app (plantillas .NET/Electron/Python) y umbral de
    severidad configurable por política.

---

## 6. Conclusión

- **¿Era necesaria la mejora?** Sí. El original no arrancaba sin dependencias, no
  priorizaba y cubría poco.
- **¿Se llevó a un nivel superior?** Sí: de prototipo .NET a analizador
  **multiplataforma, priorizado, trazable y automatizable**, con JSON para triage.
- **¿Reemplaza al analista?** No, y no debe. Es la **primera pasada** que enfoca el
  trabajo; el criterio, la validación y la fase dinámica los pone el analista
  siguiendo `GUIA_ANALISIS_APPS_ESCRITORIO.md`.
