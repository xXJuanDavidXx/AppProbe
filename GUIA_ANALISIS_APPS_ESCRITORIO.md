# Guía del analista — Análisis de seguridad de aplicaciones de escritorio

> Guía de trabajo para auditoría interna. Entorno de referencia: **Windows + WSL**.
> Objetivo: darte un procedimiento repetible para evaluar la seguridad de una app
> de escritorio, desde que recibes el build hasta que consolidas el reporte al
> desarrollador. No asume experiencia previa en este tipo de análisis.

---

## 0. Antes de empezar: alcance y encuadre

Una app de escritorio es distinta de una app web en un punto clave: **el binario
corre en la máquina del usuario**. Eso cambia el modelo de amenaza:

- El atacante puede tener **la app completa en sus manos**: la puede descompilar,
  parchear, depurar, y observar todo lo que hace localmente.
- Todo lo que esté "embebido" (secretos, lógica, claves) se considera **conocido
  por el atacante**. La ofuscación retrasa, no protege.
- El binario **interactúa con el sistema operativo**: archivos, registro,
  servicios, otros procesos, red. Ahí aparecen clases de vulnerabilidad que no
  existen en web (DLL hijacking, permisos de instalación, IPC local...).

**Reglas de encuadre (siempre):**

1. **Autorización por escrito.** Trabaja solo sobre apps propias de la empresa o
   con permiso explícito. Deja constancia del alcance.
2. **Entorno aislado.** Analiza en una **VM/sandbox** con snapshot, sin datos
   reales, idealmente sin red o con red monitorizada. Nunca en tu equipo diario.
3. **Trazabilidad.** Registra versión del build, **hash SHA-256** de cada binario,
   fecha y entorno. La herramienta de este repo ya te da los hashes.
4. **Preserva evidencia.** Guarda capturas, logs, PoCs y los reportes generados.

### Modelo de amenaza rápido (rellénalo por cada app)

| Pregunta | Ejemplo |
|---|---|
| ¿Qué protege la app? | Credenciales, datos de clientes, licencias |
| ¿Con qué privilegios corre? | Usuario / admin / servicio SYSTEM |
| ¿Con quién habla? | API propia, BD, servicios de terceros |
| ¿Quién es el atacante? | Usuario local malicioso, malware co-residente, atacante de red |
| ¿Dónde se instala? | `Program Files` (protegido) vs. `%AppData%`/`C:\` (escribible) |

---

## 1. Triage inicial: identificar qué tienes entre manos

Antes de probar nada, **identifica la tecnología**. Determina el resto del análisis.

### 1.1 Corre el analizador estático de este repo

```bash
python3 analisis_app_escritorio.py "<carpeta del build>" --formats json md pdf
```

Te da: inventario, tipo de cada binario (.NET / PE nativo / Python / Electron /
Java), firma, mitigaciones, secretos en config, e higiene del build. **Empieza
siempre por aquí**: te orienta el resto.

### 1.2 Identificación manual complementaria

| Señal | Herramienta | Qué te dice |
|---|---|---|
| Tipo de binario | **Detect It Easy (DIE)**, `file` | Packer, compilador, lenguaje |
| .NET vs nativo | DIE, `pefile`, la herramienta | Estrategia de descompilado |
| Strings | `strings -n 8`, **FLOSS** | URLs, rutas, secretos, mensajes |
| Estructura PE | **PE-bear**, **CFF Explorer**, `pefile` | Imports, secciones, recursos |
| Firma | `Get-AuthenticodeSignature` (PS), signtool, osslsigncode | Firmado y por quién |

```powershell
# En Windows (PowerShell): verifica firma REAL (incluye catálogo)
Get-AuthenticodeSignature .\App.exe | Format-List
```

```bash
# En WSL/Linux
file App.exe
strings -n 8 App.exe | grep -iE 'http|password|key|token|C:\\'
```

---

## 2. Análisis ESTÁTICO (sin ejecutar la app)

El objetivo es entender la app y encontrar defectos leyendo/descompilando, sin correrla.

### 2.1 Checklist estático transversal

- [ ] **Firma digital** válida y de la organización esperada (no solo "existe").
- [ ] **Mitigaciones de explotación** activas en binarios nativos: ASLR, DEP/NX, CFG.
- [ ] **Secretos embebidos**: claves API, contraseñas, connection strings, certificados, tokens.
- [ ] **Archivos que no deberían ir en producción**: `.pdb`, `.map`, logs, `.vshost.*`, código fuente, `web.config` de dev.
- [ ] **Config insegura**: `debug=true`, errores detallados, endpoints de prueba, TLS deshabilitado, validación de certificados apagada.
- [ ] **Dependencias con CVEs conocidos** (ver §2.6).
- [ ] **Rutas y permisos** que la app espera escribir (pistas de escalada — se confirma en dinámico).
- [ ] **Criptografía**: algoritmos débiles (MD5/SHA1/DES), claves/IV hardcodeados, ECB.
- [ ] **Actualizaciones**: ¿el updater valida firma y usa HTTPS? (vector clásico de compromiso).

### 2.2 Windows .NET (C#/VB.NET, WinForms/WPF, ClickOnce)

El código .NET compila a **CIL**, que se descompila a fuente casi original. Asume
que **todo tu código C# es legible** por quien tenga el `.exe`/`.dll`.

**Herramientas de descompilación:**
- **dnSpyEx** — descompila, **edita y depura** IL en vivo (la más completa).
- **ILSpy** / **AvaloniaILSpy** — descompilador ligero (multiplataforma).
- **dotPeek** (JetBrains) — descompilador gratuito.
- **de4dot** — desofusca binarios .NET protegidos (ConfuserEx, etc.).

**Qué buscar:**
- Secretos y connection strings en el código y en `App.config`/`web.config`
  (la herramienta ya escanea los `.config`; el código lo revisas en dnSpy).
- Uso de **DPAPI/ProtectedData** para proteger datos locales (bien) vs. claves en claro (mal).
- Deserialización insegura (`BinaryFormatter`, `SoapFormatter`, `Json.NET` con `TypeNameHandling.All`).
- Ejecución dinámica: `Process.Start`, `Assembly.Load`, reflexión sobre entrada del usuario.
- **ClickOnce** (`.application`/`.manifest`): revisa desde dónde se actualiza (URL) y si valida firma.

### 2.3 Windows nativo (C/C++, PE)

Aquí sí importa la **seguridad de memoria** y las mitigaciones.

- **Mitigaciones** (la herramienta las reporta): faltan ASLR/DEP/CFG → mayor
  impacto de un overflow. Recompilar con `/DYNAMICBASE /NXCOMPAT /guard:cf`.
- **Descompilación/RE**: **Ghidra** (gratis, NSA), **IDA Free**, **Binary Ninja**.
- **APIs peligrosas**: `strcpy`, `sprintf`, `system`, `WinExec`, `LoadLibrary`
  con rutas relativas (→ DLL hijacking), `CreateProcess` sin ruta absoluta.
- **Entropía alta** → posible packer (UPX u otro): desempaca antes de analizar
  (`upx -d`, o dump desde memoria con x64dbg + Scylla).

### 2.4 Python compilado (PyInstaller / py2exe / Nuitka)

El código Python empaquetado es **recuperable casi por completo**.

**PyInstaller (onefile o carpeta):**
```bash
# 1. Extraer el bundle
python pyinstxtractor.py App.exe        # genera App.exe_extracted/

# 2. Identificar el script principal (mismo nombre que el exe, sin extensión)
#    y los .pyc. Si falta el magic header, cópialo de otro .pyc del mismo Python.

# 3. Descompilar el bytecode
pip install decompyle3      # Python <=3.8
decompyle3 main.pyc > main.py
# Para 3.9+: usa pycdc (https://github.com/zrax/pycdc)
```
- **Nuitka** compila a C real → se trata como binario nativo (Ghidra), no como `.pyc`.
- **py2exe**: similar a PyInstaller; los `.pyc` están en `library.zip`.
- **Qué buscar** una vez tienes el `.py`: secretos, endpoints, `eval/exec`, `pickle`
  sobre datos externos, `subprocess`/`os.system` con entrada del usuario.

> La herramienta **te avisa** cuando detecta PyInstaller/py2exe/Nuitka para que
> apliques este paso.

### 2.5 Electron / Java / Qt (multiplataforma)

**Electron** (JS + Chromium empaquetado):
```bash
npx asar extract app.asar app_src/     # el código JS/HTML queda en claro
```
- Revisa `webPreferences`: **`nodeIntegration: true`** y **`contextIsolation: false`**
  son banderas rojas (un XSS pasa a RCE). La herramienta señala `app.asar` y
  `nodeIntegration`.
- Busca `eval`, `ipcRenderer` sin validación, carga de contenido remoto, secretos en el JS.
- Versión de Electron desactualizada → hereda CVEs de Chromium/Node.

**Java** (`.jar`/`.class`):
```bash
# Descompilar
java -jar cfr.jar App.jar --outputdir src/     # o jadx-gui, Procyon
unzip -p App.jar META-INF/MANIFEST.MF          # Main-Class, versión
```
- Deserialización Java insegura (gadget chains), `Runtime.exec`, dependencias con CVEs.

**Qt/C++**: se trata como nativo (§2.3); a veces hay recursos/QML embebidos legibles.

### 2.6 Dependencias vulnerables (SCA)

Los componentes de terceros suelen ser el eslabón más débil.

- Genera un **inventario de versiones** (DLLs, `.jar`, `node_modules`, wheels de Python).
- Cruza contra CVEs: **OWASP Dependency-Check**, **Trivy** (`trivy fs .`),
  **Syft** (genera SBOM) + **Grype**.
- Presta atención al **runtime embebido** (versión de .NET, Electron/Chromium, JRE, Python).

```bash
trivy fs --scanners vuln,secret ./build      # dependencias + secretos
syft ./build -o table && grype ./build       # SBOM + CVEs
```

---

## 3. Análisis DINÁMICO (ejecutando la app en entorno controlado)

Ejecuta la app en la **VM aislada con snapshot**. Observa qué hace realmente.

### 3.1 Comportamiento en el sistema (Sysinternals)

| Herramienta | Para qué |
|---|---|
| **Process Monitor (ProcMon)** | Toda la actividad de archivos, registro, procesos y red. La reina del análisis dinámico. |
| **Process Explorer** | Privilegios del proceso, DLLs cargadas, handles, integridad |
| **Autoruns** | Persistencia que instala la app (servicios, tareas, run keys) |
| **TCPView** | Conexiones de red en vivo |
| **AccessChk / icacls** | Permisos de archivos, carpetas y servicios |

**Qué buscar con ProcMon (filtra por el nombre del proceso):**
- **DLL hijacking**: `CreateFile ... NAME NOT FOUND` sobre un `.dll` en una ruta
  escribible por el usuario → la app cargará una DLL maliciosa que coloques ahí.
- Escritura de **secretos/tokens en disco** en claro (`%AppData%`, `%Temp%`, registro).
- Lectura/escritura de rutas **escribibles por usuarios sin privilegios** que la
  app corre con privilegios elevados (→ escalada).
- Ejecución de binarios auxiliares con **rutas relativas** o desde carpetas escribibles.

### 3.2 Permisos e instalación (escalada de privilegios local)

- **¿Dónde se instala?** Si va fuera de `Program Files`/`Program Files (x86)`
  (p.ej. `C:\MiApp\`), revisa permisos: si un usuario estándar puede **escribir**
  ahí y la app/servicio corre elevado → escalada.
  ```powershell
  icacls "C:\MiApp"          # ¿(M)odify o (F)ull para BUILTIN\Users o Everyone?
  ```
- **Servicios de Windows**: ¿binario en ruta escribible? ¿ruta **sin comillas**
  con espacios (*unquoted service path*)? ¿un usuario puede reconfigurar el servicio?
  ```powershell
  Get-CimInstance Win32_Service | ? { $_.PathName -notlike '"*' -and $_.PathName -like '* *' }
  # AccessChk: permisos sobre el servicio
  accesschk.exe -uwcqv "Usuarios" *
  ```
- **Tareas programadas / auto-updaters** que corren como SYSTEM desde rutas escribibles.
- **Manifest / UAC**: `requestedExecutionLevel` (¿pide admin sin necesitarlo?).

### 3.3 Tráfico de red

- **Proxy interceptor**: **Burp Suite** o **mitmproxy** apuntando el proxy del sistema.
  Muchas apps no respetan el proxy del sistema → usa **Proxifier** para forzarlas.
- **¿Usa HTTPS?** ¿**Valida el certificado**? Prueba a interceptar con tu CA:
  si la app acepta tu certificado sin quejarse → no valida (MITM posible).
  Si falla → puede tener **certificate pinning** (documenta que es un control positivo).
- **Wireshark** para protocolos no-HTTP (bases de datos, binarios propietarios).
- Busca: credenciales/tokens en tránsito, endpoints de administración, telemetría
  con datos sensibles, API keys en cabeceras.

### 3.4 Almacenamiento local y memoria

- **Dónde guarda datos**: `%AppData%`, `%LocalAppData%`, `%Temp%`, registro,
  SQLite locales. ¿Cifrados? ¿Con DPAPI o con clave hardcodeada (inútil)?
- **Memoria**: **Process Hacker** / x64dbg para buscar secretos en RAM en runtime,
  o volcar el proceso y hacer `strings` sobre el dump.
- **Depuración en vivo**: x64dbg (nativo), **dnSpyEx** (adjuntar a .NET y poner
  breakpoints), para saltarte comprobaciones o entender lógica de licencias/auth.

### 3.5 IPC y superficie local

- Named pipes, sockets locales, COM/DCOM, memoria compartida, WM_COPYDATA.
- ¿La app expone un **servidor local** (localhost:puerto)? ¿Autentica? ¿Otro
  proceso/usuario puede hablarle? (clásico en apps con "agente" + UI).

---

## 4. Registro de hallazgos y severidad

Para cada hallazgo confirmado, documenta:

```
- Título:
- Componente / archivo (+ SHA-256):
- Severidad: Crítica / Alta / Media / Baja / Informativa
- Descripción e impacto:
- Pasos para reproducir (PoC):
- Evidencia (captura/log):
- Recomendación:
```

### Criterio de severidad (guía rápida)

| Severidad | Ejemplos |
|---|---|
| **Crítica** | RCE, credenciales de producción embebidas, escalada a SYSTEM trivial, MITM sin validación de cert sobre datos sensibles |
| **Alta** | Secreto/token con acceso real, DLL hijacking explotable, deserialización insegura, updater sin validar firma |
| **Media** | Config `debug=true`, connection string con credenciales de dev, binario sin firmar, cripto débil, permisos laxos sin escalada directa |
| **Baja** | `.pdb`/símbolos distribuidos, mensajes de error verbosos, mitigaciones PE faltantes |
| **Informativa** | Imports sensibles (uso legítimo), stack tecnológico, versiones |

> **Control de falsos positivos:** los hallazgos automáticos (secretos por regex,
> "sin firma", entropía alta) son **candidatos**, no veredictos. Valídalos a mano
> antes de subir la severidad — especialmente firma por catálogo (§1.2) y secretos
> que resulten ser ejemplos o placeholders.

---

## 5. Flujo de trabajo completo (resumen operativo)

```
1. Encuadre        → autorización, VM con snapshot, registrar versión + hashes
2. Triage          → analisis_app_escritorio.py  → JSON/MD/PDF
3. Identificación  → DIE / file / strings / firma real (Get-AuthenticodeSignature)
4. Estático        → descompilar según tipo (§2), SCA de dependencias (§2.6)
5. Dinámico        → ProcMon + red (Burp) + permisos (icacls/AccessChk) (§3)
6. Validación      → confirmar hallazgos, descartar falsos positivos
7. Severidad       → clasificar (§4)
8. Reporte al dev  → consolidar lo confirmado (Media+), con PoC y remediación
9. Reprueba        → verificar correcciones sobre la nueva versión
```

---

## 6. Caja de herramientas (referencia rápida)

| Categoría | Windows | WSL / Linux |
|---|---|---|
| Identificación | Detect It Easy, PE-bear, CFF Explorer | `file`, `binwalk`, `pefile` |
| Strings | FLOSS, BinText | `strings`, FLOSS |
| .NET | dnSpyEx, ILSpy, dotPeek, de4dot | ILSpy (avalonia), `monodis` |
| Nativo (RE) | IDA Free, Binary Ninja, x64dbg | **Ghidra**, radare2/rizin |
| Python | pyinstxtractor, decompyle3, pycdc | idem |
| Electron | asar, DevTools | `npx asar`, node |
| Java | jadx, CFR, Procyon, JD-GUI | idem (todos JVM) |
| Dinámico | **Sysinternals** (ProcMon, ProcExp, Autoruns), x64dbg, Process Hacker | strace/ltrace (si aplica) |
| Red | Burp Suite, mitmproxy, Wireshark, Proxifier | mitmproxy, Wireshark, tshark |
| SCA / SBOM | Trivy, Syft+Grype, OWASP Dependency-Check | idem |
| Permisos | AccessChk, icacls, PowerShell | — (análisis en Windows) |

> **Nota Windows+WSL:** el análisis **estático** y de **red** funciona bien desde
> WSL (Ghidra, decompiladores, mitmproxy, Trivy). El análisis **dinámico de
> comportamiento y permisos** (ProcMon, servicios, DLL hijacking, firma por
> catálogo) **debe hacerse en Windows** (idealmente en una VM Windows dedicada),
> porque depende del sistema operativo real donde corre la app.

---

## 7. Estándares de referencia

- **OWASP MASVS/MASTG** — aunque es de móvil, su metodología de análisis estático/
  dinámico de binarios es directamente aplicable a escritorio.
- **OWASP Application Security Verification Standard (ASVS)** — controles de auth,
  criptografía, manejo de secretos.
- **CWE** — para clasificar hallazgos (CWE-798 credenciales hardcodeadas,
  CWE-427 DLL hijacking / ruta de búsqueda no controlada, CWE-502 deserialización,
  CWE-295 validación de certificado incorrecta, CWE-256 secreto en texto plano).
- **MITRE ATT&CK** — técnicas de persistencia/escalada para razonar el impacto.
