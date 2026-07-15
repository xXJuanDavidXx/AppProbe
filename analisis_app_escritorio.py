#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
analisis_app_escritorio.py
==========================

Analizador estatico de aplicaciones de escritorio para auditoria interna.

Soporta el triage de builds de:
  - Windows .NET   (.exe / .dll / .config / ClickOnce)
  - Windows nativo (PE C/C++)
  - Python "compilado" (PyInstaller / py2exe / Nuitka)
  - Electron       (app.asar, recursos, node_integration)
  - Java           (.jar / .class / MANIFEST)

Filosofia de diseno
-------------------
* Dependencias OPCIONALES: el nucleo funciona solo con la libreria estandar.
  `pefile` habilita el analisis PE profundo (firma, mitigaciones, imports,
  entropia/packing). `reportlab` habilita la exportacion a PDF. Si faltan,
  la herramienta sigue funcionando y lo avisa, en lugar de caerse.
* Cada hallazgo lleva SEVERIDAD, EVIDENCIA y RECOMENDACION, para que el
  analista pueda triar y consolidar el reporte al desarrollador.
* Trazabilidad: cada binario se identifica con su hash SHA-256.
* Salida en JSON (para filtrar/automatizar), Markdown (para leer) y,
  opcionalmente, XML y PDF (compatibilidad con el flujo anterior).

Uso
---
    python3 analisis_app_escritorio.py <directorio> [opciones]

    python3 analisis_app_escritorio.py ./build --formats json md --min-severity low
    python3 analisis_app_escritorio.py ./build --out ./reportes

NOTA: Este es un analizador ESTATICO. La fase dinamica (trafico, memoria,
DLL hijacking en ejecucion, permisos, etc.) se documenta en la guia del
analista: ver GUIA_ANALISIS_APPS_ESCRITORIO.md
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import IntEnum
from pathlib import Path
from typing import Iterable, Optional

# --------------------------------------------------------------------------- #
# Dependencias opcionales
# --------------------------------------------------------------------------- #
try:
    import pefile  # type: ignore
    HAVE_PEFILE = True
except ImportError:  # pragma: no cover
    pefile = None  # type: ignore
    HAVE_PEFILE = False

try:
    from reportlab.lib.pagesizes import letter  # type: ignore
    from reportlab.pdfgen import canvas  # type: ignore
    HAVE_REPORTLAB = True
except ImportError:  # pragma: no cover
    HAVE_REPORTLAB = False


# --------------------------------------------------------------------------- #
# Modelo de datos
# --------------------------------------------------------------------------- #
class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        return cls[value.strip().upper()]


@dataclass
class Finding:
    """Un hallazgo puntual sobre un archivo."""
    file: str
    category: str          # p.ej. "secreto", "pe", "config", "firma"
    severity: Severity
    title: str
    description: str
    recommendation: str = ""
    evidence: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


@dataclass
class FileReport:
    """Todo lo detectado sobre un archivo concreto."""
    path: str
    relpath: str
    extension: str
    kind: str = "desconocido"   # dotnet, pe-nativo, python, electron, java, config, ...
    size: int = 0
    sha256: str = ""
    findings: list[Finding] = field(default_factory=list)
    facts: dict = field(default_factory=dict)  # datos neutros (no hallazgos)

    def add(self, f: Finding) -> None:
        self.findings.append(f)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "relpath": self.relpath,
            "extension": self.extension,
            "kind": self.kind,
            "size": self.size,
            "sha256": self.sha256,
            "facts": self.facts,
            "findings": [f.to_dict() for f in self.findings],
        }


# --------------------------------------------------------------------------- #
# Utilidades
# --------------------------------------------------------------------------- #
TEXT_EXTS = {
    ".config", ".xml", ".json", ".txt", ".ini", ".yml", ".yaml", ".application",
    ".manifest", ".cfg", ".env", ".ps1", ".bat", ".cmd", ".js", ".ts", ".html",
    ".htm", ".cs", ".vb", ".sql", ".properties", ".settings",
    ".pem", ".key", ".crt", ".cer", ".pub", ".asc",
}

MAX_TEXT_SCAN_BYTES = 5 * 1024 * 1024   # 5 MB por archivo de texto
CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(CHUNK), b""):
                h.update(block)
        return h.hexdigest()
    except OSError:
        return ""


def shannon_entropy(data: bytes) -> float:
    """Entropia de Shannon (0..8). Cerca de 8 => cifrado/comprimido/empacado."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def read_text(path: Path, limit: int = MAX_TEXT_SCAN_BYTES) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(limit)
    except OSError:
        return None


def read_head(path: Path, n: int = 4096) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def redact(value: str, keep: int = 4) -> str:
    """Enmascara un secreto dejando visibles pocos caracteres para trazar."""
    value = value.strip().strip("'\"")
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * min(len(value) - keep, 12)


# --------------------------------------------------------------------------- #
# Deteccion de tipo de archivo
# --------------------------------------------------------------------------- #
def detect_kind(path: Path, ext: str, head: bytes) -> str:
    name = path.name.lower()
    if name == "app.asar" or name.endswith(".asar"):
        return "electron"
    if ext == ".jar" or ext == ".class":
        return "java"
    if ext in (".pyc", ".pyd"):
        return "python"
    if head[:2] == b"MZ":
        # PE. Refinamos mas abajo con pefile si esta disponible.
        return "pe"
    if ext in (".config", ".application", ".manifest") or ext == ".xml":
        return "config"
    if ext in TEXT_EXTS:
        return "texto"
    return "desconocido"


# --------------------------------------------------------------------------- #
# Reglas de deteccion de secretos (estatico, sobre texto)
# --------------------------------------------------------------------------- #
# (regex, categoria, severidad, titulo)
SECRET_RULES = [
    (re.compile(r'password\s*[:=]\s*["\']?([^"\'\s<>]{3,})', re.I),
     "secreto", Severity.HIGH, "Posible contrasena en texto plano"),
    (re.compile(r'(?:pwd|passwd)\s*[:=]\s*["\']?([^"\'\s<>]{3,})', re.I),
     "secreto", Severity.HIGH, "Posible contrasena en texto plano"),
    (re.compile(r'(?:api[_-]?key|apikey)\s*[:=]\s*["\']?([A-Za-z0-9_\-]{8,})', re.I),
     "secreto", Severity.HIGH, "Posible API key"),
    (re.compile(r'(?:secret|client[_-]?secret)\s*[:=]\s*["\']?([A-Za-z0-9_\-/+]{8,})', re.I),
     "secreto", Severity.HIGH, "Posible secreto/credencial"),
    (re.compile(r'(?:token|bearer)\s*[:=]\s*["\']?([A-Za-z0-9_\-\.]{12,})', re.I),
     "secreto", Severity.MEDIUM, "Posible token"),
    (re.compile(r'AKIA[0-9A-Z]{16}'),
     "secreto", Severity.CRITICAL, "AWS Access Key ID"),
    (re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'),
     "secreto", Severity.CRITICAL, "Clave privada embebida"),
    (re.compile(r'ey[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}'),
     "secreto", Severity.MEDIUM, "Posible JWT embebido"),
    (re.compile(r'(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis)://[^\s"\'<>]+:[^\s"\'<>]+@',
                re.I),
     "secreto", Severity.HIGH, "URI de conexion con credenciales"),
]

# Patrones tipicos de connection strings de .NET / ADO.NET
CONNSTR_RE = re.compile(
    r'(?:connectionstring|data source|initial catalog|server)\s*=', re.I)
CONNSTR_CREDS_RE = re.compile(
    r'(?:password|pwd)\s*=\s*[^;"\'\s]+', re.I)


def scan_secrets(text: str, report: FileReport) -> None:
    seen: set[tuple[str, str]] = set()
    for rule, cat, sev, title in SECRET_RULES:
        for m in rule.finditer(text):
            secret = m.group(1) if m.groups() else m.group(0)
            key = (title, secret[:24])
            if key in seen:
                continue
            seen.add(key)
            line_no = text.count("\n", 0, m.start()) + 1
            report.add(Finding(
                file=report.relpath, category=cat, severity=sev, title=title,
                description=f"Coincidencia en linea {line_no}.",
                evidence=f"{redact(secret)} (linea {line_no})",
                recommendation="Externalizar el secreto (variables de entorno, "
                               "almacen de secretos, DPAPI/Keychain). No versionar "
                               "credenciales ni distribuirlas en el build.",
            ))


def scan_dotnet_config(text: str, report: FileReport) -> None:
    """Reglas especificas de archivos .config / web.config / app.config .NET."""
    # Cadena de conexion con credenciales embebidas
    if CONNSTR_RE.search(text) and CONNSTR_CREDS_RE.search(text):
        report.add(Finding(
            file=report.relpath, category="config", severity=Severity.HIGH,
            title="Cadena de conexion con credenciales",
            description="El archivo contiene una connection string con usuario/clave.",
            evidence="connectionString con password=...",
            recommendation="Usar autenticacion integrada (Integrated Security=SSPI) "
                           "o cifrar la seccion con aspnet_regiis / ProtectedData.",
        ))
    # Modo debug activo
    if re.search(r'<compilation[^>]*\bdebug\s*=\s*"true"', text, re.I):
        report.add(Finding(
            file=report.relpath, category="config", severity=Severity.MEDIUM,
            title="Compilacion en modo debug",
            description='<compilation debug="true"> activo en el build entregado.',
            evidence='compilation debug="true"',
            recommendation='Desactivar debug ("false") en builds de produccion.',
        ))
    # customErrors off => fuga de stack traces
    if re.search(r'<customErrors[^>]*mode\s*=\s*"Off"', text, re.I):
        report.add(Finding(
            file=report.relpath, category="config", severity=Severity.LOW,
            title="customErrors deshabilitado",
            description="Los errores detallados pueden exponer trazas internas.",
            evidence='customErrors mode="Off"',
            recommendation='Configurar customErrors mode="RemoteOnly" u "On".',
        ))


# --------------------------------------------------------------------------- #
# Analisis PE (requiere pefile)
# --------------------------------------------------------------------------- #
DANGEROUS_IMPORTS = {
    b"WriteProcessMemory", b"CreateRemoteThread", b"VirtualAllocEx",
    b"SetWindowsHookExA", b"SetWindowsHookExW", b"WinExec", b"ShellExecuteA",
    b"ShellExecuteW", b"URLDownloadToFileA", b"URLDownloadToFileW", b"system",
    b"LoadLibraryA", b"LoadLibraryW", b"GetProcAddress",
}

# Flags de IMAGE_OPTIONAL_HEADER.DllCharacteristics
DLLCHAR = {
    "ASLR": 0x0040,          # DYNAMIC_BASE
    "HIGH_ENTROPY_VA": 0x0020,
    "DEP_NX": 0x0100,        # NX_COMPAT
    "SEH": 0x0400,           # NO_SEH (invertido)
    "CFG": 0x4000,           # GUARD_CF
    "FORCE_INTEGRITY": 0x0080,
}


def analyze_pe(path: Path, report: FileReport) -> None:
    if not HAVE_PEFILE:
        report.facts["pe"] = "pefile no instalado: analisis PE omitido"
        # Solo firma "basica" no es posible sin parsear; lo avisamos una vez.
        return
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
        ])
    except Exception as e:  # pragma: no cover
        report.add(Finding(
            file=report.relpath, category="pe", severity=Severity.INFO,
            title="PE no analizable",
            description=f"No se pudo parsear el PE: {e}",
        ))
        return

    facts = report.facts

    # Arquitectura
    machine = pe.FILE_HEADER.Machine
    facts["arquitectura"] = {0x14c: "x86", 0x8664: "x64", 0xaa64: "ARM64"}.get(
        machine, hex(machine))

    # .NET / CLR
    is_dotnet = False
    try:
        com = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        is_dotnet = com.VirtualAddress != 0 and com.Size != 0
    except Exception:
        pass
    facts["dotnet"] = is_dotnet
    report.kind = "dotnet" if is_dotnet else "pe-nativo"

    # Timestamp de compilacion
    try:
        ts = pe.FILE_HEADER.TimeDateStamp
        facts["compilado"] = datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None
    except Exception:
        facts["compilado"] = None

    # Firma digital (Authenticode) - presencia del directorio de seguridad
    signed = hasattr(pe, "DIRECTORY_ENTRY_SECURITY") and bool(
        getattr(pe, "DIRECTORY_ENTRY_SECURITY", None))
    if not signed:
        # Fallback: revisar el data directory de seguridad
        try:
            sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            signed = sec.VirtualAddress != 0 and sec.Size != 0
        except Exception:
            signed = False
    facts["firmado"] = signed
    if not signed:
        report.add(Finding(
            file=report.relpath, category="firma", severity=Severity.MEDIUM,
            title="Binario sin firma Authenticode embebida",
            description="El PE no contiene una firma Authenticode embebida. OJO: "
                        "esto NO descarta firma por catalogo (.cat), tipica en "
                        "binarios del sistema y algunos instaladores. Confirmar en "
                        "Windows con `Get-AuthenticodeSignature` o signtool antes de "
                        "reportar como no firmado.",
            recommendation="Firmar los binarios distribuibles propios con un "
                           "certificado de code-signing. La presencia de firma tampoco "
                           "valida la cadena de confianza: verificarla con signtool "
                           "(Windows) u osslsigncode (Linux/WSL).",
        ))

    # Mitigaciones de explotacion (DllCharacteristics)
    try:
        dc = pe.OPTIONAL_HEADER.DllCharacteristics
        mit = {
            "ASLR": bool(dc & DLLCHAR["ASLR"]),
            "DEP_NX": bool(dc & DLLCHAR["DEP_NX"]),
            "CFG": bool(dc & DLLCHAR["CFG"]),
            "SEH": not bool(dc & DLLCHAR["SEH"]),  # NO_SEH invertido
            "FORCE_INTEGRITY": bool(dc & DLLCHAR["FORCE_INTEGRITY"]),
        }
        facts["mitigaciones"] = mit
        faltantes = [k for k in ("ASLR", "DEP_NX", "CFG") if not mit[k]]
        if faltantes:
            report.add(Finding(
                file=report.relpath, category="pe", severity=Severity.LOW,
                title=f"Mitigaciones ausentes: {', '.join(faltantes)}",
                description="El binario no habilita todas las mitigaciones de "
                            "explotacion recomendadas.",
                evidence=f"DllCharacteristics={hex(dc)}",
                recommendation="Compilar con /DYNAMICBASE (ASLR), /NXCOMPAT (DEP) "
                               "y /guard:cf (Control Flow Guard).",
            ))
    except Exception:
        pass

    # Imports peligrosos (informativo; muchos son legitimos)
    dangerous_found = set()
    try:
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in entry.imports:
                if imp.name and imp.name in DANGEROUS_IMPORTS:
                    dangerous_found.add(imp.name.decode(errors="ignore"))
    except Exception:
        pass
    if dangerous_found:
        facts["imports_sensibles"] = sorted(dangerous_found)
        report.add(Finding(
            file=report.relpath, category="pe", severity=Severity.INFO,
            title="APIs sensibles importadas",
            description="El binario importa APIs frecuentes en inyeccion/ejecucion. "
                        "Es informativo: pueden ser usos legitimos.",
            evidence=", ".join(sorted(dangerous_found)),
            recommendation="Revisar en analisis dinamico como se usan estas APIs.",
        ))

    pe.close()

    # Empaquetado / cifrado por entropia (sobre archivo completo, hasta 8 MB)
    try:
        with open(path, "rb") as fh:
            data = fh.read(8 * 1024 * 1024)
        ent = shannon_entropy(data)
        facts["entropia"] = round(ent, 3)
        if ent >= 7.2:
            report.add(Finding(
                file=report.relpath, category="pe", severity=Severity.LOW,
                title="Entropia alta (posible empaquetado/cifrado)",
                description=f"Entropia {ent:.2f}/8. Puede indicar packer, ofuscacion "
                            "o recursos comprimidos embebidos.",
                recommendation="Confirmar con detect-it-easy/DIE. Si es un packer, "
                               "desempacar antes de analizar.",
            ))
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# Detectores por tipo de plataforma
# --------------------------------------------------------------------------- #
def analyze_python_bundle(path: Path, report: FileReport, head: bytes) -> None:
    """Marcadores de PyInstaller / py2exe / Nuitka en un binario o carpeta."""
    report.kind = "python"
    blob = read_head(path, 512 * 1024)
    markers = {
        b"PyInstaller": "PyInstaller",
        b"pyi-": "PyInstaller",
        b"MEIPASS": "PyInstaller (onefile)",
        b"py2exe": "py2exe",
        b"Nuitka": "Nuitka",
        b"python3": "CPython embebido",
    }
    detected = sorted({v for k, v in markers.items() if k in blob})
    if detected:
        report.facts["python_empaquetador"] = detected
        report.add(Finding(
            file=report.relpath, category="python", severity=Severity.INFO,
            title=f"Empaquetado Python detectado: {', '.join(detected)}",
            description="El binario incluye un runtime de Python empaquetado; el "
                        "codigo fuente suele ser recuperable.",
            recommendation="Extraer con pyinstxtractor y descompilar los .pyc "
                           "(decompyle3/uncompyle6) para revisar logica y secretos. "
                           "Ver la guia (seccion Python compilado).",
        ))


def analyze_pyc(path: Path, report: FileReport) -> None:
    report.kind = "python"
    report.add(Finding(
        file=report.relpath, category="python", severity=Severity.LOW,
        title="Bytecode Python (.pyc)",
        description="Bytecode compilado; descompilable a fuente aproximada.",
        recommendation="Descompilar (decompyle3) y revisar por secretos/logica sensible.",
    ))


def analyze_electron(path: Path, report: FileReport) -> None:
    report.kind = "electron"
    report.add(Finding(
        file=report.relpath, category="electron", severity=Severity.INFO,
        title="Paquete Electron (asar) detectado",
        description="El codigo de la app (JS/HTML) vive dentro del asar y es "
                    "extraible en texto claro.",
        recommendation="Extraer con `npx asar extract app.asar out/`. Revisar "
                       "nodeIntegration, contextIsolation, uso de eval, y secretos "
                       "en el JS. Ver la guia (seccion Electron).",
    ))
    # Intento ligero de leer marcadores de configuracion insegura
    blob = read_head(path, 2 * 1024 * 1024)
    if b"nodeIntegration" in blob and b"nodeIntegration:true" in blob.replace(b" ", b""):
        report.add(Finding(
            file=report.relpath, category="electron", severity=Severity.HIGH,
            title="nodeIntegration habilitado",
            description="nodeIntegration:true en el renderer amplia el impacto de un XSS "
                        "a ejecucion de codigo nativo.",
            recommendation="Deshabilitar nodeIntegration y habilitar contextIsolation.",
        ))


def analyze_java(path: Path, report: FileReport) -> None:
    report.kind = "java"
    report.add(Finding(
        file=report.relpath, category="java", severity=Severity.INFO,
        title="Artefacto Java detectado",
        description="Los .jar/.class son descompilables a fuente legible.",
        recommendation="Descompilar con CFR/Procyon/jadx. Revisar el MANIFEST, "
                       "dependencias (CVEs) y secretos embebidos.",
    ))


DEBUG_EXTS = {".pdb", ".map", ".ilk"}


def analyze_file(path: Path, base: Path, scan_secrets_flag: bool) -> FileReport:
    ext = path.suffix.lower()
    head = read_head(path)
    try:
        size = path.stat().st_size
    except OSError:
        size = 0

    kind = detect_kind(path, ext, head)
    report = FileReport(
        path=str(path),
        relpath=str(path.relative_to(base)) if _is_relative(path, base) else str(path),
        extension=ext,
        kind=kind,
        size=size,
    )

    # Hash solo para binarios / archivos relevantes (evita hashear todo el arbol
    # innecesariamente, pero da trazabilidad a lo que importa).
    if kind in ("pe", "python", "electron", "java") or ext in DEBUG_EXTS:
        report.sha256 = sha256_file(path)

    # --- Enrutamiento por tipo ---
    if head[:2] == b"MZ":
        analyze_pe(path, report)
        # Un PE tambien puede ser un bundle de Python (PyInstaller onefile)
        if b"MEIPASS" in read_head(path, 256 * 1024) or b"PyInstaller" in read_head(path, 256 * 1024):
            analyze_python_bundle(path, report, head)
    elif kind == "electron":
        analyze_electron(path, report)
    elif kind == "java":
        analyze_java(path, report)
    elif ext == ".pyc":
        analyze_pyc(path, report)

    # Archivos de depuracion / simbolos
    if ext in DEBUG_EXTS or path.name.lower().endswith((".vshost.exe", ".vshost.application")):
        report.add(Finding(
            file=report.relpath, category="build", severity=Severity.LOW,
            title="Artefacto de depuracion/simbolos en el build",
            description=f"Archivo '{path.name}' no deberia distribuirse en produccion.",
            recommendation="Excluir .pdb/.map/símbolos y binarios *.vshost.* del paquete final.",
        ))

    # --- Escaneo de secretos y config sobre texto ---
    if scan_secrets_flag:
        is_texty = ext in TEXT_EXTS or kind in ("config", "texto")
        if is_texty and size <= MAX_TEXT_SCAN_BYTES:
            text = read_text(path)
            if text:
                scan_secrets(text, report)
                if ext in (".config", ".application", ".xml") or path.name.lower().endswith(".config"):
                    scan_dotnet_config(text, report)

    return report


def _is_relative(path: Path, base: Path) -> bool:
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
# Orquestacion
# --------------------------------------------------------------------------- #
def walk_directory(directory: Path, scan_secrets_flag: bool) -> list[FileReport]:
    reports: list[FileReport] = []
    for root, _dirs, files in os.walk(directory):
        for name in files:
            p = Path(root) / name
            if p.is_symlink():
                continue
            try:
                reports.append(analyze_file(p, directory, scan_secrets_flag))
            except Exception as e:  # una falla por archivo no debe abortar el scan
                fr = FileReport(path=str(p), relpath=name, extension=p.suffix.lower())
                fr.add(Finding(
                    file=name, category="error", severity=Severity.INFO,
                    title="Error al analizar archivo", description=str(e)))
                reports.append(fr)
    return reports


def summarize(reports: list[FileReport]) -> dict:
    counts = {s.label: 0 for s in Severity}
    total = 0
    for r in reports:
        for f in r.findings:
            counts[f.severity.label] += 1
            total += 1
    return {
        "archivos_analizados": len(reports),
        "total_hallazgos": total,
        "por_severidad": counts,
    }


# --------------------------------------------------------------------------- #
# Reportes
# --------------------------------------------------------------------------- #
def build_document(reports: list[FileReport], min_sev: Severity) -> dict:
    filtered = []
    for r in reports:
        keep = [f for f in r.findings if f.severity >= min_sev]
        if keep or r.facts:
            rr = r.to_dict()
            rr["findings"] = [f.to_dict() for f in keep]
            filtered.append(rr)
    return {
        "meta": {
            "herramienta": "analisis_app_escritorio.py",
            "version": "2.0",
            "fecha": datetime.now(timezone.utc).astimezone().isoformat(),
            "pefile_disponible": HAVE_PEFILE,
            "min_severidad": min_sev.label,
        },
        "resumen": summarize(reports),
        "archivos": filtered,
    }


def write_json(doc: dict, out: Path) -> None:
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] JSON: {out}")


SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def write_markdown(reports: list[FileReport], doc: dict, out: Path) -> None:
    lines: list[str] = []
    m = doc["meta"]
    s = doc["resumen"]
    lines.append("# Reporte de analisis estatico de aplicacion de escritorio\n")
    lines.append(f"- **Fecha:** {m['fecha']}")
    lines.append(f"- **Herramienta:** {m['herramienta']} v{m['version']}")
    lines.append(f"- **Analisis PE (pefile):** {'disponible' if m['pefile_disponible'] else 'NO disponible'}")
    lines.append(f"- **Severidad minima mostrada:** {m['min_severidad']}\n")
    lines.append("## Resumen\n")
    lines.append(f"- Archivos analizados: **{s['archivos_analizados']}**")
    lines.append(f"- Total de hallazgos: **{s['total_hallazgos']}**\n")
    lines.append("| Severidad | Hallazgos |")
    lines.append("|---|---|")
    for sev in SEV_ORDER:
        lines.append(f"| {sev.label} | {s['por_severidad'][sev.label]} |")
    lines.append("")

    # Hallazgos ordenados por severidad
    all_findings: list[tuple[Severity, FileReport, Finding]] = []
    for r in reports:
        for f in r.findings:
            all_findings.append((f.severity, r, f))
    all_findings.sort(key=lambda t: -int(t[0]))

    lines.append("## Hallazgos (ordenados por severidad)\n")
    if not all_findings:
        lines.append("_Sin hallazgos._\n")
    for sev, r, f in all_findings:
        lines.append(f"### [{sev.label}] {f.title}")
        lines.append(f"- **Archivo:** `{r.relpath}`")
        if r.sha256:
            lines.append(f"- **SHA-256:** `{r.sha256}`")
        lines.append(f"- **Categoria:** {f.category}")
        lines.append(f"- **Descripcion:** {f.description}")
        if f.evidence:
            lines.append(f"- **Evidencia:** {f.evidence}")
        if f.recommendation:
            lines.append(f"- **Recomendacion:** {f.recommendation}")
        lines.append("")

    # Inventario de archivos con datos neutros
    lines.append("## Inventario tecnico\n")
    lines.append("| Archivo | Tipo | Tamano | Firmado | SHA-256 |")
    lines.append("|---|---|---|---|---|")
    for r in reports:
        firmado = r.facts.get("firmado")
        firmado_s = {True: "si", False: "NO", None: "-"}.get(firmado, "-")
        sha = (r.sha256[:16] + "...") if r.sha256 else "-"
        lines.append(f"| `{r.relpath}` | {r.kind} | {r.size} | {firmado_s} | `{sha}` |")
    lines.append("")

    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"[+] Markdown: {out}")


def write_xml(reports: list[FileReport], out: Path) -> None:
    root = ET.Element("reporte")
    ET.SubElement(root, "fecha").text = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for r in reports:
        nodo = ET.SubElement(root, "archivo", nombre=r.relpath, extension=r.extension,
                             tipo=r.kind, sha256=r.sha256)
        firmado = r.facts.get("firmado")
        ET.SubElement(nodo, "firma_digital").text = (
            "Firmado" if firmado else ("NO firmado" if firmado is False else "No aplica"))
        hs = ET.SubElement(nodo, "hallazgos")
        for f in r.findings:
            h = ET.SubElement(hs, "hallazgo", severidad=f.severity.label, categoria=f.category)
            ET.SubElement(h, "titulo").text = f.title
            ET.SubElement(h, "descripcion").text = f.description
            if f.evidence:
                ET.SubElement(h, "evidencia").text = f.evidence
            if f.recommendation:
                ET.SubElement(h, "recomendacion").text = f.recommendation
    ET.ElementTree(root).write(out, encoding="utf-8", xml_declaration=True)
    print(f"[+] XML: {out}")


def write_pdf(reports: list[FileReport], doc: dict, out: Path) -> None:
    if not HAVE_REPORTLAB:
        print("[!] reportlab no instalado: PDF omitido "
              "(pip install reportlab para habilitarlo).")
        return
    c = canvas.Canvas(str(out), pagesize=letter)
    width, height = letter
    y = height - 40

    def line(txt: str, x: int = 50, dy: int = 14, font: str = "Helvetica", sz: int = 10):
        nonlocal y
        if y < 60:
            c.showPage()
            y = height - 40
        c.setFont(font, sz)
        c.drawString(x, y, txt[:120])
        y -= dy

    line("Reporte de Analisis Estatico - App de Escritorio", font="Helvetica-Bold", sz=13, dy=22)
    line(f"Fecha: {doc['meta']['fecha']}")
    s = doc["resumen"]
    line(f"Archivos: {s['archivos_analizados']}  |  Hallazgos: {s['total_hallazgos']}")
    counts = s["por_severidad"]
    line("  ".join(f"{k}:{v}" for k, v in counts.items()))
    y -= 8

    all_findings = [(f.severity, r, f) for r in reports for f in r.findings]
    all_findings.sort(key=lambda t: -int(t[0]))
    for sev, r, f in all_findings:
        line(f"[{sev.label}] {f.title}", font="Helvetica-Bold", dy=15)
        line(f"Archivo: {r.relpath}", x=65)
        if f.evidence:
            line(f"Evidencia: {f.evidence}", x=65)
        if f.recommendation:
            line(f"Rec: {f.recommendation}", x=65)
        y -= 6
    c.save()
    print(f"[+] PDF: {out}")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Analizador estatico de aplicaciones de escritorio (auditoria interna).")
    p.add_argument("directorio", nargs="?", help="Directorio del build a analizar.")
    p.add_argument("--out", default=".", help="Directorio de salida de reportes (def: .).")
    p.add_argument("--formats", nargs="+", default=["json", "md"],
                   choices=["json", "md", "xml", "pdf"],
                   help="Formatos de reporte (def: json md).")
    p.add_argument("--min-severity", default="info",
                   help="Severidad minima a incluir: info|low|medium|high|critical.")
    p.add_argument("--no-secrets", action="store_true",
                   help="Desactiva el escaneo de secretos en archivos de texto.")
    p.add_argument("--name", default="reporte_analisis",
                   help="Nombre base de los archivos de reporte.")
    return p.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)

    directorio = args.directorio
    if not directorio:
        directorio = input("Ingrese el path del directorio a analizar: ").strip()

    base = Path(directorio).expanduser()
    if not base.is_dir():
        print(f"[x] El directorio no existe: {base}", file=sys.stderr)
        return 2

    try:
        min_sev = Severity.from_str(args.min_severity)
    except KeyError:
        print(f"[x] Severidad invalida: {args.min_severity}", file=sys.stderr)
        return 2

    if not HAVE_PEFILE:
        print("[!] 'pefile' no esta instalado: el analisis PE profundo (firma, "
              "mitigaciones, imports, entropia) se omitira.")
        print("    Instalar con:  pip install pefile")

    print(f"[*] Analizando: {base}")
    reports = walk_directory(base, scan_secrets_flag=not args.no_secrets)
    doc = build_document(reports, min_sev)

    out_dir = Path(args.out).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = args.name

    if "json" in args.formats:
        write_json(doc, out_dir / f"{stem}.json")
    if "md" in args.formats:
        write_markdown(reports, doc, out_dir / f"{stem}.md")
    if "xml" in args.formats:
        write_xml(reports, out_dir / f"{stem}.xml")
    if "pdf" in args.formats:
        write_pdf(reports, doc, out_dir / f"{stem}.pdf")

    s = doc["resumen"]
    print(f"\n[=] Resumen: {s['archivos_analizados']} archivos, "
          f"{s['total_hallazgos']} hallazgos "
          f"({', '.join(f'{k}:{v}' for k, v in s['por_severidad'].items() if v)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
