# 🛡️ SIEM  v4.0 — Windows Security Monitor

[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4?style=flat-square&logo=windows&logoColor=white)](https://www.microsoft.com/windows)
[![License](https://img.shields.io/badge/license-MIT-22c55e?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/status-active-22c55e?style=flat-square)](CHANGELOG.md)
[![CVSS](https://img.shields.io/badge/scoring-CVSS%20v3.1-dc2626?style=flat-square)](https://nvd.nist.gov/vuln-metrics/cvss)
[![NVD](https://img.shields.io/badge/database-NVD%20%2F%20NIST-1d4ed8?style=flat-square)](https://nvd.nist.gov/)

> **SIEM ligero para Windows 11** con detección de eventos en tiempo real, alertas Telegram, clasificación de riesgo CVSS y consulta automática de CVEs contra la NVD. Diseñado para entornos de auditoría, homelab y Blue Team operations.

---

## 📐 Arquitectura del Sistema

```
┌─────────────────────────────────────────────────────────────────┐
│                        SIEM Personal v4.0                       │
│                                                                 │
│   Windows Event Logs          siem_consola.py (Entry Point)     │
│   ┌──────────────┐            ┌────────────────────────────┐    │
│   │  Security    │──────────▶ │       SIEMConfig           │    │
│   │  System      │            │   (config.yaml + .env)     │    │
│   └──────────────┘            └───────────┬────────────────┘    │
│                                           │                     │
│                              ┌────────────▼────────────────┐    │
│                              │      EventProcessor         │    │
│                              │  ┌──────────────────────┐   │    │
│                              │  │ IDs: 4625, 4740,     │   │    │
│                              │  │ 1102, 4719, 4720...  │   │    │
│                              │  └──────────┬───────────┘   │    │
│                              └─────────────┼───────────────┘    │
│                         ┌──────────────────┤                    │
│                         │                  │                    │
│              ┌──────────▼──────┐  ┌────────▼────────┐          │
│              │ TelegramNotifier│  │   LogManager    │          │
│              │  rate limiting  │  │  rotation + gz  │          │
│              │  cooldown/type  │  │  Logs/ Alertas/ │          │
│              └─────────────────┘  └─────────────────┘          │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                     Herramientas de Auditoría                   │
│                                                                 │
│   vuln_hp.py                    scan_ports.py                   │
│   ┌─────────────────────┐       ┌────────────────────────┐     │
│   │ nmap -sV (1-1024)   │       │ ThreadPoolExecutor     │     │
│   │        │            │       │ puertos 1-1024         │     │
│   │ NVD API v2.0        │       │ concurrente            │     │
│   │ CVSS v3.1 scoring   │       └────────────────────────┘     │
│   │ caché disco TTL     │                                       │
│   │ reporte JSON        │                                       │
│   └─────────────────────┘                                       │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Componentes

### `siem_consola.py` — Monitor de Eventos en Tiempo Real

- Lectura de Windows Event Logs via `win32evtlog` (modo **solo lectura**, riesgo host: 0/10)
- Detección de eventos críticos de seguridad (ver tabla completa abajo)
- Alertas inmediatas por Telegram con rate limiting y cooldown por tipo de evento
- Contexto de riesgo del inventario SQLite en cada alerta (Fase 6, solo lectura; sin inventario, la alerta sale igual)
- Rotación automática de logs (días + tamaño máximo + compresión `.gz`)
- Memoria de eventos con ventana temporal configurable (previene spam)
- Shutdown limpio via `SIGINT` / `SIGTERM` / `SIGBREAK` (Windows)

### `vuln_hp.py` — Clasificador de Riesgo y CVEs

- Escaneo de servicios con `nmap -sV` (puertos 1-1024); modo **`--deep`** suma huella de SO (`-O`, Admin/Npcap) y scripts SMB seguros (dialectos, SMBv1, firma)
- Consulta a la [NVD API v2.0](https://nvd.nist.gov/developers/vulnerabilities) **CPE-primero** (`cpeName` + evaluador de rangos de `configurations`) y `keywordSearch` solo como fallback
- Cada CVE lleva **veredicto** (confirmado/posible) y **confianza** (alta/media/baja): solo las confirmadas suman al scoring — un host no salta a ALTO por una coincidencia de texto
- Clasificación ejecutiva del host: `CRÍTICO / ALTO / MEDIO / BAJO` + CVSS posible separado
- Caché persistente en disco con TTL configurable (evita rate limit de NVD)
- Retry con backoff exponencial ante errores HTTP 429
- **Cola multihost** con perfiles (`--profile standard|deep`, `--targets-file`), allowlist RFC1918 por defecto (`--allow-public` para forzar) y resumen de métricas (tiempo, llamadas NVD/host, % confirmadas)
- **Inventario SQLite** (`inventory.db`): historial, diff nuevo/resuelto entre escaneos y stats — `python -m siem.inventory stats|fp|context`
- Exportación de reporte en formato **JSON** (`schema_version: 2`) con identidad y métricas

### `scan_ports.py` — Escáner Rápido de Red

- Escaneo concurrente de puertos 1-1024 con `ThreadPoolExecutor` (50 hilos, timeout 1s)
- Bajo impacto en redes locales — evita falsos cerrados y carga contra routers hogareños
- Acepta IP o hostname (`localhost`, `router.lan`) con resolución automática
- Salida `--json` para Splunk / ELK / scripts (`{"target","ip","open_ports"}`)

---

## 🔍 Eventos Monitoreados

| Event ID | Descripción | Severidad | Alerta Telegram |
| ---------- | ------------- | ----------- | ----------------- |
| `4625` | Login fallido | 🔴 Alto | ✅ Sí |
| `4648` | Login con credenciales explícitas | 🟠 Medio | ❌ No |
| `4719` | Política de auditoría modificada | 🔴 Alto | ✅ Sí |
| `4720` | Cuenta de usuario creada | 🟠 Medio | ❌ No |
| `4726` | Cuenta de usuario eliminada | 🔴 Alto | ✅ Sí |
| `4740` | Cuenta bloqueada | 🔴 Alto | ✅ Sí |
| `7031` | Servicio detenido inesperadamente | 🟡 Medio | ❌ No |
| `7036` | Cambio de estado en servicio | 🟡 Bajo | ❌ No |
| `1102` | **Log de auditoría BORRADO** | 🔴 Crítico | ✅ Sí |

---

## 🛠️ Requisitos

| Requisito | Versión | Notas |
| ----------- | --------- | ------- |
| Windows | 10 / 11 | Requerido para `win32evtlog` |
| Python | 3.10+ | Testado en 3.13 |
| nmap | Cualquiera | Solo para `vuln_hp.py` — debe estar en `PATH` |
| NVD API Key | — | Opcional pero recomendada — [obtener aquí](https://nvd.nist.gov/developers/request-an-api-key) |

---

## 📦 Instalación

```powershell
# 1. Clonar el repositorio
git clone https://github.com/Lucas18062025/SIEM_Windows_11.git
cd SIEM_Windows_11

# 2. Crear entorno virtual e instalar dependencias (uv recomendado)
uv venv
uv pip install -r requirements.txt

# Si no usás uv:
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# 3. Configurar variables de entorno
copy .env.example .env
# Editar .env con tu token de Telegram, chat ID y API key de NVD
```

---

## 💻 Uso

> ⚠️ Ejecutar **PowerShell como Administrador** — requerido para acceder a Event Logs de seguridad.

```powershell
# Activar entorno virtual
.venv\Scripts\activate

# ── SIEM Principal (monitoreo continuo)
python siem_consola.py

# ── Escanear puertos de un host (IP o hostname)
python scan_ports.py 192.168.1.1
python scan_ports.py 192.168.1.1 --json   # salida JSON para Splunk/ELK

# ── Análisis de vulnerabilidades + CVEs
python vuln_hp.py 192.168.1.1
python vuln_hp.py 192.168.1.1 --deep            # + huella de SO y scripts SMB (Admin)
python vuln_hp.py 192.168.1.1 192.168.1.2 --profile standard   # cola multihost con métricas
python vuln_hp.py --targets-file targets.txt --profile deep    # una IP por línea (RFC1918)

# ── Inventario (historial, diffs, falsos positivos manuales, contexto)
python -m siem.inventory stats
python -m siem.inventory fp CVE-2016-0178 --ip 192.168.100.50
python -m siem.inventory context 192.168.100.50

# ── Verificar instalación (usar .venv o PYTHONUTF8=1 en consola Windows)
.venv\Scripts\python.exe verify_siem.py
```

**Para detener el SIEM:** `Ctrl+C` — shutdown limpio, el host no sufre cambios.

---

## 🌐 Demo

Landing del proyecto: **https://siem-windows-11.lucaslean1806.workers.dev/**
(`netlify-site/`, deploy Cloudflare Workers desde GitHub).

---

## ⚙️ Configuración

Toda la configuración se centraliza en `config.yaml` y `.env`:

```yaml
# config.yaml — parámetros operacionales
timing:
  scan_interval_seconds: 10
  memory_window_seconds: 3600

telegram:
  cooldown_per_type_seconds: 60
  global_rate_limit_per_minute: 20
```

```env
# .env — credenciales (nunca commitear)
TELEGRAM_TOKEN=tu_token_aqui
TELEGRAM_CHAT_ID=tu_chat_id
NVD_API_KEY=tu_api_key_nvd
CONTACT_NOMBRE=Lucas Villagra
CONTACT_PORTFOLIO=https://portafolio.lucaslean1806.workers.dev/
CONTACT_LINKEDIN=https://www.linkedin.com/in/lucas-villagra-cybersecurity/
```

---

## 📁 Estructura del Proyecto

```
SIEM_Windows_11/
├── siem/                    # Módulos del SIEM
│   ├── __init__.py           # Inicializador del paquete
│   ├── config.py            # Gestión de configuración
│   ├── models.py            # Dataclasses tipadas (EventData, RateLimitState)
│   ├── event_processor.py   # Procesamiento de eventos Windows
│   ├── log_manager.py       # Rotación y escritura de logs
│   ├── notifier.py          # Integración Telegram
│   ├── cpe_matcher.py       # Evaluador de rangos CPE de la NVD (Fase 2)
│   ├── identity.py          # Identidad del objetivo → CPE candidates (Fase 1)
│   └── inventory.py         # Inventario SQLite + diffs + stats (Fases 4-6)
├── netlify-site/            # Landing estática (deploy Cloudflare Workers)
├── wrangler.toml            # Deploy: worker `siem` + assets
├── .github/                 # Workflows CI
├── siem_consola.py          # Entry point del SIEM
├── vuln_hp.py               # Escáner de vulnerabilidades + CVEs
├── scan_ports.py            # Escáner rápido de puertos
├── verify_siem.py           # Verificación de instalación
├── config.yaml              # Configuración operacional
├── requirements.txt         # Dependencias Python
├── pyproject.toml           # Metadata del proyecto
├── .env.example             # Template de variables de entorno (.env nunca se commitea)
├── tests/                   # Suite de pruebas unitarias
├── .gitignore
├── CHANGELOG.md
├── ROADMAP.md               # Plan de mejoras futuras (identidad, CPE, inventario)
└── LICENSE
```

---

## ⚠️ Aviso Legal

Este software es de uso **exclusivamente defensivo y educativo**. Las herramientas de escaneo (`scan_ports.py`, `vuln_hp.py`) deben ejecutarse **únicamente** en redes o hosts con autorización explícita del propietario.

El desarrollador no se responsabiliza por el uso indebido de este software.

---

## 👤 Operador

**Lucas Villagra** — Cybersecurity Analyst, Ethical Hacker · AI Orchestrator · NOA, Argentina

[![Portfolio](https://img.shields.io/badge/Portfolio-portafolio.lucaslean1806-0f172a?style=flat-square&logo=github)](https://portafolio.lucaslean1806.workers.dev/)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-lucas--villagra--cybersecurity-0a66c2?style=flat-square&logo=linkedin)](https://www.linkedin.com/in/lucas-villagra-cybersecurity)
[![Google Cybersecurity](https://img.shields.io/badge/Google-Cybersecurity%20Certificate-4285f4?style=flat-square&logo=google)](https://www.coursera.org/professional-certificates/google-cybersecurity)
