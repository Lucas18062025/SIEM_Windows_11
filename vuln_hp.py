#!/usr/bin/env python3
"""
vuln_hp.py — Escáner de servicios + búsqueda de CVEs
=====================================================
Desarrollado por: Lucas Villagra
Portfolio: https://portafolio.lucaslean1806.workers.dev/

Requisitos:
    - nmap instalado y en el PATH
    - pip install python-nmap requests python-dotenv

Uso:
    python vuln_hp.py 127.0.0.1
"""

from __future__ import annotations

import ipaddress  # ✅ FIX #1 — validación de IP
import os
import sys
import time
import json
from datetime import datetime, timezone  # ✅ FIX #2 — TTL con timezone-aware
from typing import List, Dict

import subprocess

import nmap
import requests
from dotenv import load_dotenv

from siem.cpe_matcher import evaluate_cve, parse_cpe
from siem.identity import (
    build_cpe_candidates,
    parse_smb_os_discovery,
    parse_smb_protocols,
    smb_implies_windows,
    windows_cpe_version,
)
from siem.inventory import InventoryStore

# ── Configuraciones ──────────────────────────────────────────
VERSION = "2.4"

# ✅ FIX #2 — TTL del caché en segundos (24 horas)
# Motivo: CVSS scores se actualizan, CVEs se retiran o se re-analizan.
# Un caché sin expiración sirve datos potencialmente obsoletos al analista.
CACHE_TTL_SECONDS = 86_400  # 24 horas

# ── Cargar .env ──────────────────────────────────────────────
load_dotenv()

# ── Contacto (desde .env) ────────────────────────────────────
CONTACTO = {
    "nombre"   : os.getenv("CONTACT_NOMBRE",    "Lucas Villagra"),
    "portfolio": os.getenv("CONTACT_PORTFOLIO", "https://portafolio.lucaslean1806.workers.dev/"),
    "linkedin" : os.getenv("CONTACT_LINKEDIN",  "https://www.linkedin.com/in/lucas-villagra-cybersecurity/"),
}

# ── API NVD desde .env ───────────────────────────────────────
API_KEY = os.getenv("NVD_API_KEY")
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# ── Puertos críticos conocidos ───────────────────────────────
PUERTOS_CRITICOS = {
    445 : {"peso": 3, "razon": "SMB — EternalBlue, ransomware"},
    135 : {"peso": 2, "razon": "RPC — vector de movimiento lateral"},
    139 : {"peso": 2, "razon": "NetBIOS — enumeración de red"},
    22  : {"peso": 1, "razon": "SSH — fuerza bruta"},
    23  : {"peso": 3, "razon": "Telnet — credenciales en texto plano"},
    21  : {"peso": 2, "razon": "FTP — credenciales en texto plano"},
    3389: {"peso": 3, "razon": "RDP — BlueKeep, fuerza bruta"},
    80  : {"peso": 1, "razon": "HTTP — sin cifrado"},
    8080: {"peso": 1, "razon": "HTTP alternativo"},
    443 : {"peso": 0, "razon": "HTTPS — cifrado OK"},
}

# ── Caché en disco con TTL ───────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
CACHE_FILE = os.path.join(BASE_DIR, "cache_cve.json")


def _now_ts() -> float:
    """Timestamp UTC actual como float (compatible con json.dump)."""
    return datetime.now(timezone.utc).timestamp()


def cargar_cache() -> Dict:
    """
    Carga el caché desde disco al iniciar.

    ✅ FIX #2 — estructura con TTL:
        { "query_string": {"data": [...], "ts": 1712345678.0} }

    Entries expiradas (> CACHE_TTL_SECONDS) se descartan al cargar.
    """
    if not os.path.exists(CACHE_FILE):
        return {}
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            raw: Dict = json.load(f)
    except Exception:
        print("[*] Caché corrupto — iniciando vacío")
        return {}

    ahora  = _now_ts()
    valido = {
        k: v for k, v in raw.items()
        if isinstance(v, dict)
        and "ts" in v
        and (ahora - v["ts"]) < CACHE_TTL_SECONDS
    }

    expirados = len(raw) - len(valido)
    if expirados:
        print(f"[*] Caché: {len(valido)} entries válidas, {expirados} expiradas descartadas")
        guardar_cache(valido)  # F-15: podar entradas vencidas del disco
    else:
        print(f"[*] Caché cargado: {len(valido)} queries previas ✅")

    return valido


def guardar_cache(cache: Dict) -> None:
    """Guarda el caché en disco después de cada consulta."""
    try:
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(cache, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"[!] No se pudo guardar el caché: {e}")


# Cargar caché al inicio
_cache_cve: Dict = cargar_cache()

# ── Métricas de corrida (Fase 5 del roadmap: llamadas NVD / caché) ──
_METRICAS: Dict[str, int] = {"nvd_calls": 0, "cache_hits": 0}


def reset_metricas() -> None:
    _METRICAS["nvd_calls"] = 0
    _METRICAS["cache_hits"] = 0


def snapshot_metricas() -> Dict[str, int]:
    return dict(_METRICAS)


# ── Validación de IP ─────────────────────────────────────────
def validar_ip(ip: str) -> str:
    """
    ✅ FIX #1 — Valida que el argumento sea una IP pública o privada válida.

    Sin esto, `python vuln_hp.py google.com` ejecutaría nmap contra
    un hostname externo sin ninguna advertencia, violando el principio
    de autorización explícita del aviso legal.

    Raises:
        SystemExit: Si la IP no es válida.

    Returns:
        str: La IP normalizada (IPv4 o IPv6).
    """
    try:
        obj = ipaddress.ip_address(ip)
        return str(obj)
    except ValueError:
        print(f"❌ '{ip}' no es una dirección IP válida.")
        print(f"   Uso: python {sys.argv[0]} <IP>")
        print(f"   Ejemplo: python {sys.argv[0]} 192.168.1.1")
        print(f"   ℹ️  Para escanear hostnames, resolvé primero con nslookup.")
        sys.exit(1)


# ── Validación de nmap ───────────────────────────────────────
def verificar_nmap() -> bool:
    try:
        nm = nmap.PortScanner()
        nm.scan("127.0.0.1", "80", arguments="-sV", sudo=False)
        return True
    except nmap.PortScannerError:
        return False
    except Exception:
        # F-16: antes se devolvía True — se minicalaba errores reales
        return False


# ── Escaneo nmap ─────────────────────────────────────────────
_DEEP_ARGS = "-sV --open -O --script smb-os-discovery,smb-protocols,smb2-security-mode"
_STD_ARGS = "-sV --open"


def _identity_from_scan(nm, host: str) -> Dict:
    """Fase 1: identidad fusionada (huella de SO + scripts SMB seguros)."""
    identity: Dict = {
        "os_name": "", "os_version": "", "os_build": None, "os_accuracy": 0,
        "sources": [], "smb": {"dialects": [], "signing_required": None, "smbv1": None},
    }
    try:
        host_data = nm[host]
    except Exception:
        return identity
    try:
        matches = host_data.get("osmatch", []) or []
        if matches:
            best = max(matches, key=lambda m: float(m.get("accuracy", 0) or 0))
            identity["os_name"] = best.get("name", "") or ""
            identity["os_version"] = best.get("version", "") or ""
            identity["os_accuracy"] = int(float(best.get("accuracy", 0) or 0))
            identity["sources"].append("nmap -O")
    except Exception:
        pass
    scripts = host_data.get("script", {}) or {}
    if isinstance(scripts, dict):
        smb_os = parse_smb_os_discovery(str(scripts.get("smb-os-discovery", "")))
        if smb_os["os_name"] and not identity["os_name"]:
            identity["os_name"] = smb_os["os_name"]
            identity["sources"].append("smb-os-discovery")
        if smb_os["os_build"] and not identity["os_build"]:
            identity["os_build"] = smb_os["os_build"]
        dialects = parse_smb_protocols(str(scripts.get("smb-protocols", "")))
        if dialects:
            identity["smb"]["dialects"] = dialects
            identity["smb"]["smbv1"] = any(d.startswith("1.") for d in dialects)
            if not identity["os_name"]:
                implied = smb_implies_windows(dialects)
                if implied["os_name"]:
                    identity["os_name"] = implied["os_name"]
                    identity["sources"].extend(implied["sources"])
        signing_out = str(scripts.get("smb2-security-mode", "")).lower()
        if "signing" in signing_out:
            identity["smb"]["signing_required"] = "required" in signing_out
    return identity


def _merge_smb_text_identity(identity: Dict, target: str) -> Dict:
    """python-nmap descarta scripts por puerto: se releen por texto (solo deep)."""
    try:
        proc = subprocess.run(
            ["nmap", "-Pn", "-p", "445",
             "--script", "smb-os-discovery,smb-protocols,smb2-security-mode", target],
            capture_output=True, text=True, timeout=120)
        out = proc.stdout or ""
    except Exception:
        return identity
    if not out:
        return identity
    smb_os = parse_smb_os_discovery(out)
    if smb_os["os_name"] and not identity["os_name"]:
        identity["os_name"] = smb_os["os_name"]
        identity["sources"].append("smb-os-discovery")
    if smb_os["os_build"] and not identity["os_build"]:
        identity["os_build"] = smb_os["os_build"]
    dialects = parse_smb_protocols(out)
    if dialects:
        identity["smb"]["dialects"] = dialects
        identity["smb"]["smbv1"] = any(d.startswith("1.") for d in dialects)
        identity["sources"].append("smb-protocols")
        if not identity["os_name"]:
            implied = smb_implies_windows(dialects)
            if implied["os_name"]:
                identity["os_name"] = implied["os_name"]
                identity["sources"].extend(implied["sources"])
    low = out.lower()
    if "message signing" in low:
        identity["smb"]["signing_required"] = "required" in low
    return identity


def run_nmap_detailed(ip: str, deep: bool = False) -> tuple:
    """
    Escanea la IP con nmap -sV y devuelve (servicios, identidad).

    Fase 1: con deep=True suma huella de SO (-O) y scripts SMB seguros;
    si eso falla (sin Admin/Npcap), cae al escaneo estándar sin morir.
    Solo contra IPs de tu red local o con autorización.
    """
    try:
        nm = nmap.PortScanner()
        print(f"\n[*] Escaneando {ip} con nmap...")
        print(f"[*] Esto puede tardar 1-3 minutos...")
        if deep:
            try:
                nm.scan(ip, "1-1024", arguments=_DEEP_ARGS)
            except Exception as exc:
                print(f"  ⚠️ Escaneo profundo no disponible ({exc}); uso estándar.")
                nm.scan(ip, "1-1024", arguments=_STD_ARGS)
        else:
            nm.scan(ip, "1-1024", arguments=_STD_ARGS)
    except nmap.PortScannerError:
        print("\n❌ nmap no encontrado.")
        print("   https://nmap.org/download — marcá 'Add to PATH'")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ ERROR en nmap: {e}")
        print("   Corré como Administrador")
        sys.exit(1)

    results = []
    hosts   = nm.all_hosts()
    if not hosts:
        print(f"\n⚠️ Host {ip} no respondió o está filtrado.")
        ident = _identity_from_scan(nm, ip)
        return results, (_merge_smb_text_identity(ident, ip) if deep else ident)

    host = hosts[0]
    for proto in nm[host].all_protocols():
        for port in sorted(nm[host][proto].keys()):
            entry = nm[host][proto][port]
            results.append({
                "port"    : port,
                "proto"   : proto,
                "service" : entry.get("name",      ""),
                "product" : entry.get("product",   ""),
                "version" : entry.get("version",   ""),
                "extrainfo": entry.get("extrainfo", ""),
                "state"   : entry.get("state",     ""),
            })
    ident = _identity_from_scan(nm, host)
    return results, (_merge_smb_text_identity(ident, ip) if deep else ident)


def run_nmap(ip: str) -> List[Dict]:
    """Compat: escaneo estándar, devuelve solo los servicios."""
    services, _identity = run_nmap_detailed(ip, deep=False)
    return services


# ── Búsqueda de CVEs ─────────────────────────────────────────
def _nvd_fetch(params: Dict) -> Optional[Dict]:
    """Una consulta NVD con retry/backoff. Devuelve el JSON o None."""
    headers = {"apiKey": API_KEY} if API_KEY else {}
    resp = None
    for intento in range(3):
        try:
            _METRICAS["nvd_calls"] += 1
            resp = requests.get(NVD_API, params=params, headers=headers, timeout=20)
            if resp.status_code == 200:
                break
            if resp.status_code == 403:
                print("  ❌ ERROR 403: API key inválida.")
                return None
            if resp.status_code == 429:
                espera = 2 ** intento * 10
                print(f"  ⚠️ Rate limit. Reintentando en {espera}s (intento {intento + 1}/3)...")
                time.sleep(espera)
                continue
            print(f"  ❌ ERROR HTTP {resp.status_code}")
            return None
        except requests.exceptions.Timeout:
            espera = 2 ** intento
            print(f"  ⚠️ Timeout. Reintentando en {espera}s...")
            time.sleep(espera)
        except requests.exceptions.ConnectionError:
            print("  ❌ Error de red.")
            return None
        except Exception as e:
            print(f"  ❌ Error inesperado: {e}")
            return None
    else:
        print("  ❌ Falló después de 3 intentos.")
        return None
    if resp is None or resp.status_code != 200:
        return None
    try:
        return resp.json()
    except Exception as e:
        print(f"  ❌ Respuesta inválida de NVD: {e}")
        return None


def _veredicto_rank(cve: Dict) -> int:
    return {("confirmado", "alta"): 3, ("confirmado", "media"): 2}.get(
        (cve.get("veredicto", ""), cve.get("confianza", "")), 1
        if cve.get("veredicto") == "posible" else 0)


def _procesar_registros(registros: List[Dict], fuente: str,
                        candidates: List[Dict]) -> List[Dict]:
    """Extrae CVEs válidas y les asigna veredicto/confianza (Fases 2-3)."""
    out: List[Dict] = []
    for v in registros:
        cve_id = (v.get("cve", {}) or {}).get("id")
        if not cve_id:
            continue
        parts = cve_id.split("-")
        if len(parts) < 2 or not parts[1].isdigit():
            continue
        if int(parts[1]) < 2015:
            continue
        metrics = (v.get("cve", {}) or {}).get("metrics", {}) or {}
        score = None
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entry = metrics.get(metric_key)
            if not entry:
                continue
            score = entry[0].get("cvssData", {}).get("baseScore")
            if score is not None:
                break
        if score is None:
            emoji, label = "⚪", "SIN SCORE"
        elif score >= 7.0:
            emoji, label = "🔴", "CRÍTICO/ALTO"
        elif score >= 4.0:
            emoji, label = "🟡", "MEDIO"
        else:
            emoji, label = "🟢", "BAJO"

        veredicto, confianza = "posible", "baja"
        cpe_matched, rango, motivo = "", {}, "coincidencia por keywordSearch"
        if fuente == "cpe":
            ev = evaluate_cve(v, candidates)
            if not ev["aplica"]:
                continue
            cpe_matched, rango, motivo = ev["criteria"], ev["rango"], ev["motivo"]
            cand = parse_cpe(ev["candidate"])
            es_so_windows = cand["part"] == "o" and cand["vendor"] == "microsoft"
            if es_so_windows:
                # CPE de SO = release afectada; el parche instalado no se
                # puede probar remotamente solo con el release.
                veredicto, confianza = "posible", "media"
                motivo += "; parche del SO no verificado remotamente"
            else:
                veredicto, confianza = "confirmado", "alta"
        out.append({
            "id": cve_id, "score": score, "severity": label, "emoji": emoji,
            "veredicto": veredicto, "confianza": confianza, "fuente": fuente,
            "cpe_matched": cpe_matched, "rango": rango, "motivo": motivo,
        })
    return out


def _paginar_nvd(data: Dict, params: Dict) -> List[Dict]:
    """Sigue páginas de NVD (v2.0: startIndex/totalResults). Máx 5, sin repetir."""
    headers = {"apiKey": API_KEY} if API_KEY else {}
    seen: set = set()
    out: List[Dict] = []
    response_data = data
    for _page in range(5):
        page_vulns = response_data.get("vulnerabilities", []) or []
        for v in page_vulns:
            cve_id = (v.get("cve", {}) or {}).get("id")
            if cve_id and cve_id not in seen:
                seen.add(cve_id)
                out.append(v)
        total = response_data.get("totalResults", 0)
        if not page_vulns or len(out) >= total:
            break
        start_index = response_data.get("startIndex", 0) + len(page_vulns)
        try:
            _METRICAS["nvd_calls"] += 1
            resp_next = requests.get(
                NVD_API, params={**params, "startIndex": start_index},
                headers=headers, timeout=20)
            if resp_next.status_code != 200:
                break
            response_data = resp_next.json()
        except Exception as e:
            print(f"  ⚠️ Error en página siguiente de NVD: {e}")
            break
    return out


def find_cve(product: str, version: str,
             cpe_candidates: Optional[List[Dict]] = None) -> List[Dict]:
    """Busca CVEs: CPE exacto primero (Fase 2), keyword como fallback.

    Devuelve dicts con id/score/severity/emoji (compat) más
    ``veredicto`` (confirmado/posible), ``confianza`` (alta/media/baja),
    ``fuente`` (cpe/keyword), ``cpe_matched``, ``rango`` y ``motivo``.
    Caché en disco TTL 24 h por estrategia+consulta; top 5 por servicio.
    """
    candidates = cpe_candidates or []
    exactas = [c for c in candidates
               if parse_cpe(c.get("cpe", ""))["version"] not in ("*", "")]
    q = " ".join(filter(None, [product, version]))
    if not product and not exactas:
        return []

    # --- Estrategia: una consulta por cada CPE exacto, o keyword único ---
    planes: List[tuple] = []
    if exactas:
        for cand in exactas:
            planes.append((f"cpe:{cand['cpe']}",
                           {"cpeName": cand["cpe"], "resultsPerPage": 20},
                           "cpe", [cand], cand["cpe"]))
    else:
        planes.append((f"kw:{q}", {"keywordSearch": q, "resultsPerPage": 20},
                       "keyword", [], q))

    merged: Dict[str, Dict] = {}
    for cache_key, params, fuente, cand_list, label in planes:
        entry = _cache_cve.get(cache_key)
        if entry and (_now_ts() - entry.get("ts", 0)) < CACHE_TTL_SECONDS:
            _METRICAS["cache_hits"] += 1
            print(f"  [>] '{label}' (caché disco ⚡)")
            # Copias: mutar el resultado (ej. FP manual) no debe contaminar el caché.
            parcial = [dict(c) for c in entry["data"]]
        else:
            print(f"  [>] Buscando CVEs para: {label}")
            data = _nvd_fetch(params)
            if data is None:
                parcial = []
            else:
                registros = _paginar_nvd(data, params)
                parcial = _procesar_registros(registros, fuente, cand_list)
                parcial.sort(
                    key=lambda x: (_veredicto_rank(x), x["score"] or 0),
                    reverse=True)
                parcial = parcial[:5]
            _cache_cve[cache_key] = {"data": parcial, "ts": _now_ts()}
            guardar_cache(_cache_cve)
            time.sleep(0.6)  # cortesía con la API de NVD
        for cve in parcial:
            prev = merged.get(cve["id"])
            if prev is None or _veredicto_rank(cve) > _veredicto_rank(prev):
                merged[cve["id"]] = dict(cve)

    results = sorted(merged.values(),
                     key=lambda x: (_veredicto_rank(x), x["score"] or 0),
                     reverse=True)
    return results[:5]


# ── Calcular riesgo por puerto ───────────────────────────────
def calcular_riesgo(port: int, cves: List[Dict]) -> Dict:
    """
    Score por puerto separando evidencia confirmada de posible (Fase 3).

    Solo las CVE ``confirmadas`` suman peso CVSS. Una ``posible`` (keyword
    sin versión, o CPE de SO sin parche verificado) se reporta aparte y no
    escala el riesgo: así un host no salta a ALTO sin evidencia.
    Compat: dicts legacy sin ``veredicto`` cuentan como confirmados.
    """
    score_base   = PUERTOS_CRITICOS.get(port, {}).get("peso",  0)
    razon_puerto = PUERTOS_CRITICOS.get(port, {}).get("razon", "")

    # Los FP marcados a mano en el inventario no cuentan ni suman (Fase 4).
    activas = [c for c in cves if not c.get("manual_false_positive")]
    confirmadas = [c for c in activas if c.get("veredicto", "confirmado") == "confirmado"]
    posibles = [c for c in activas if c.get("veredicto", "confirmado") != "confirmado"]
    score_cves = max(
        [c["score"] for c in confirmadas if c.get("score")],
        default=0,
    )
    score_posible = max(
        [c["score"] for c in posibles if c.get("score")],
        default=0,
    )

    if score_cves >= 9.0:
        peso_cve = 3
    elif score_cves >= 7.0:
        peso_cve = 2
    elif score_cves >= 4.0:
        peso_cve = 1
    else:
        peso_cve = 0

    score_total = min(score_base + peso_cve, 10)

    alertas = []
    if port == 445  and score_cves >= 7.0: alertas.append("⚠️ SMB expuesto + CVEs críticas → riesgo alto de ransomware")
    if port == 3389 and score_cves >= 7.0: alertas.append("⚠️ RDP expuesto + CVEs críticas → riesgo de acceso remoto")
    if port == 23:                          alertas.append("⚠️ Telnet activo → deshabilitar inmediatamente")
    if port == 21:                          alertas.append("⚠️ FTP activo → reemplazar por SFTP")
    if score_total >= 7:   alertas.append("🔴 ACCIÓN URGENTE: atención inmediata requerida")
    elif score_total >= 4: alertas.append("🟡 ACCIÓN RECOMENDADA: revisar en los próximos días")
    if posibles and not confirmadas:
        alertas.append(
            f"⚠️ {len(posibles)} CVE posible(s) sin confirmar "
            f"(CVSS máx {score_posible}): verificar versión/parches, no confirmado")

    return {
        "score"       : score_total,
        "score_cvss"  : score_cves,
        "score_cvss_posible": score_posible,
        "cves_confirmadas": len(confirmadas),
        "cves_posibles": len(posibles),
        "razon_puerto": razon_puerto,
        "alertas"     : alertas,
    }


# ── Clasificación del host completo ─────────────────────────
def clasificar_host(resultados: List[Dict]) -> Dict:
    """
    Clasificación ejecutiva del host.

    Suma los scores de todos los puertos para dar un veredicto
    global del host — lo que aparece en un dashboard real de SOC.
    """
    riesgo_total = sum(r["riesgo"]["score"] for r in resultados)
    cvss_max     = max(
        (r["riesgo"]["score_cvss"] for r in resultados),
        default=0,
    )
    cvss_posible_max = max(
        (r["riesgo"].get("score_cvss_posible", 0) for r in resultados),
        default=0,
    )

    if riesgo_total >= 15 or cvss_max >= 9.0:
        nivel  = "🔴 CRÍTICO"
        accion = "Acción inmediata requerida. Aislar o parchear urgente."
    elif riesgo_total >= 8 or cvss_max >= 7.0:
        nivel  = "🟠 ALTO"
        accion = "Revisar y parchear en las próximas 24-48 horas."
    elif riesgo_total >= 4:
        nivel  = "🟡 MEDIO"
        accion = "Planificar parches en los próximos días."
    else:
        nivel  = "🟢 BAJO"
        accion = "Mantener monitoreo regular."

    return {
        "nivel"       : nivel,
        "riesgo_total": riesgo_total,
        "cvss_max"    : cvss_max,
        "cvss_posible_max": cvss_posible_max,
        "accion"      : accion,
    }


# ── Exportar reporte ─────────────────────────────────────────
def exportar_reporte(ip: str, services: List, resultados: List, host_info: Dict,
                       identity: Optional[Dict] = None,
                       metricas: Optional[Dict] = None) -> str:
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    nombre    = f"reporte_{ip.replace('.', '_')}_{timestamp}.json"
    reporte   = {
        "schema_version": 2,
        "metadata": {
            "herramienta" : f"vuln_hp.py v{VERSION}",
            "desarrollador": CONTACTO["nombre"],
            "portfolio"   : CONTACTO["portfolio"],
            "fecha"       : datetime.now().isoformat(),
            "ip_objetivo" : ip,
        },
        "identidad": identity or {},
        "metricas": metricas or {},
        "clasificacion_host"  : host_info,
        "servicios_detectados": len(services),
        "resultados"          : resultados,
    }
    ruta = os.path.join(BASE_DIR, nombre)
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(reporte, f, indent=2, ensure_ascii=False)
    return nombre


# ── Banner ───────────────────────────────────────────────────
def mostrar_banner(ip: str) -> None:
    print("=" * 60)
    print(f"  🔍 vuln_hp.py — Escáner de servicios + CVEs v{VERSION}")
    print("=" * 60)
    print(f"  👤 Desarrollado por : {CONTACTO['nombre']}")
    print(f"  🌐 Portafolio       : {CONTACTO['portfolio']}")
    print(f"  💼 LinkedIn         : {CONTACTO['linkedin']}")
    print("=" * 60)
    print(f"  🎯 IP objetivo  : {ip}")
    print(f"  📡 Puertos      : 1-1024")
    print(f"  🔑 NVD API      : {'✅ configurada' if API_KEY else '⚠️  sin key (rate limit bajo)'}")
    print(f"  📅 Filtro CVEs  : 2015+")
    print(f"  📊 Scoring      : CVSS v3.1 (peor caso)")
    print(f"  🔁 Retry        : backoff exponencial (3 intentos)")
    print(f"  💾 Caché        : disco con TTL {CACHE_TTL_SECONDS // 3600}h")
    print(f"  📋 Límite CVEs  : top 5 por servicio")
    print(f"  🏠 Clasificación: nivel de riesgo del host")
    print(f"  📄 Export       : JSON automático")
    print("=" * 60)
    print("  ⚠️  USO AUTORIZADO ÚNICAMENTE en redes propias")
    print("  ⚠️  o con permiso explícito del propietario")
    print("=" * 60)


# ── Main ─────────────────────────────────────────────────────
def main() -> None:
    """Punto de entrada: uno o varios hosts, perfiles y métricas (Fase 5)."""

    if not API_KEY:
        print("⚠️  ADVERTENCIA: NVD_API_KEY no configurada.")
        print("   Rate limit reducido (5 req/30s vs 50 req/30s con key).")
        print("   Obtener key gratuita: https://nvd.nist.gov/developers/request-an-api-key")
        print()

    argv = sys.argv[1:]
    deep = "--deep" in argv
    use_inventory = "--no-inventory" not in argv
    allow_public = "--allow-public" in argv
    profile = "deep" if deep else "standard"
    targets: list = []
    positional: list = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--profile":
            if i + 1 >= len(argv):
                print("❌ --profile requiere valor (standard|deep)")
                sys.exit(1)
            profile = argv[i + 1]
            deep = profile == "deep"
            i += 2
        elif tok == "--targets-file":
            if i + 1 >= len(argv):
                print("❌ --targets-file requiere una ruta")
                sys.exit(1)
            try:
                with open(argv[i + 1], encoding="utf-8") as fh:
                    for raw in fh:
                        raw = raw.strip()
                        if raw and not raw.startswith("#"):
                            targets.append(raw)
            except OSError as exc:
                print(f"❌ No se pudo leer el archivo de objetivos '{argv[i + 1]}': {exc}")
                print("   Crealo con una IP por línea (ver targets.example.txt)"
                      " o pasá las IPs por argumento.")
                sys.exit(1)
            i += 2
        elif tok.startswith("--"):
            i += 1
        else:
            positional.append(tok)
            i += 1
    if profile not in ("standard", "deep"):
        print(f"❌ Perfil inválido: {profile} (usar standard|deep)")
        sys.exit(1)
    deep = profile == "deep"
    targets.extend(positional)
    if not targets:
        print(f"\nUso: python {sys.argv[0]} <IP> [<IP>...] [--deep|--profile standard|deep] [--targets-file RUTA]")
        print(f"Ejemplo: python {sys.argv[0]} 192.168.1.1 192.168.1.2 --profile deep")
        sys.exit(1)

    # Validación + allowlist privada por defecto (Fase 5)
    ips: list = []
    for raw_ip in targets:
        ip = validar_ip(raw_ip.strip())
        if not allow_public and not ipaddress.ip_address(ip).is_private:
            print(f"⚠️  {ip} no es privada; salteando (usar --allow-public para forzarlo)")
            continue
        ips.append(ip)
    if not ips:
        print("❌ Sin objetivos válidos.")
        sys.exit(1)

    print("[*] Verificando dependencias...")
    if not verificar_nmap():
        print("❌ nmap no disponible.")
        print("   https://nmap.org/download — marcá 'Add to PATH'")
        sys.exit(1)
    print("[*] nmap ✅")

    _resumen_hosts: list = []
    _t_total = time.time()
    for _idx, ip in enumerate(ips, start=1):
        reset_metricas()
        _t0 = time.time()
        print(f"\n### [{_idx}/{len(ips)}] {ip} (perfil {profile})")
        mostrar_banner(ip)


        # ── 1. Escaneo ───────────────────────────────────────────
        services, identity = run_nmap_detailed(ip, deep=deep)
        cpe_candidates = build_cpe_candidates(identity, services)
        if identity.get("os_name") or identity.get("smb", {}).get("dialects"):
            print(f"  🪟 Identidad: {identity.get('os_name') or 'Windows (sin detalle)'}"
                  f" (fuentes: {', '.join(identity.get('sources', [])) or 'banner'},"
                  f" CPEs: {[c['cpe'] for c in cpe_candidates]})")
            if identity.get("smb", {}).get("dialects"):
                print(f"  🗄️  SMB: dialectos {identity['smb']['dialects']},"
                      f" SMBv1={identity['smb']['smbv1']},"
                      f" firma requerida={identity['smb']['signing_required']}")
        if not services:
            print("\n[!] Sin servicios abiertos en 1-1024.")
            _resumen_hosts.append({'ip': ip, 'servicios': 0, 'confirmadas': 0, 'posibles': 0, 'metricas': {**snapshot_metricas(), 'duracion_segundos': round(time.time() - _t0, 2)}})
            continue

        print(f"\n[+] Servicios en {ip}:")
        print(f"{'PROTO':<6} {'PUERTO':<8} {'ESTADO':<12} {'SERVICIO':<12} {'PRODUCTO + VERSIÓN'}")
        print("-" * 60)
        for s in services:
            pv = f"{s['product']} {s['version']} {s['extrainfo']}".strip()
            print(f"{s['proto']:<6} {s['port']:<8} {s['state']:<12} {s['service']:<12} {pv}")

        # ── 2. CVEs + Riesgo ─────────────────────────────────────
        print(f"\n[*] Consultando CVEs (2015+, CVSS real, caché {CACHE_TTL_SECONDS // 3600}h TTL)...")
        print("-" * 60)

        encontrados = 0
        con_cves    = []
        sin_cves    = []
        resultados  = []

        # FP manuales previos de este host (Fase 4): se etiquetan y no suman.
        fps_manual: set = set()
        if use_inventory:
            try:
                fps_manual = InventoryStore().false_positive_cves(ip)
            except Exception:
                fps_manual = set()

        for s in services:
            es_windows = s["port"] in (135, 139, 445) or "windows" in (
                s["product"] or "").lower()
            svc_candidates = (cpe_candidates if es_windows
                              else build_cpe_candidates({}, [s]))
            cves = find_cve(s["product"] or s["service"], s["version"],
                            svc_candidates)
            for _cve in cves:
                if _cve["id"] in fps_manual:
                    _cve["manual_false_positive"] = True
            label = f"{s['service']} | {s['product']} {s['version']}".strip(" |")
            riesgo = calcular_riesgo(s["port"], cves)
            display_version = s["version"] or (
                f"{identity.get('os_name')} build {identity.get('os_build')}"
                if es_windows and identity.get("os_name") else "")
            _rel = (windows_cpe_version(str(identity.get("os_name", "")),
                                         int(identity["os_build"]) if identity.get("os_build") else None)
                    if es_windows else "*")
            version_exacta = s["version"] or (
                f"{identity.get('os_name')} {_rel}" if _rel != "*" else "")
            if any(c.get("veredicto") == "confirmado" for c in cves):
                confianza = "alta — CPE/versión evaluada"
            elif cves:
                confianza = "baja/media — CVE posible no confirmada"
            elif version_exacta:
                confianza = "media — sin coincidencias (versión detectada)"
            else:
                confianza = "baja — sin versión detectada"
            entrada = {
                "puerto"  : s["port"],
                "servicio": label,
                "cves"    : cves,
                "riesgo"  : riesgo,
                "version_detectada": display_version,
                "confianza_cve": confianza,
            }
            resultados.append(entrada)
            if cves:
                encontrados += len(cves)
                con_cves.append((label, cves, s["port"], riesgo, version_exacta))
            else:
                sin_cves.append((label, s["port"], riesgo, version_exacta))

        # Mostrar — mayor riesgo primero
        for label, cves, port, riesgo, version in sorted(con_cves, key=lambda x: x[3]["score"], reverse=True):
            print(f"\n  🚨 PUERTO {port} — {label}")
            if not version:
                print("  ⚠️  Coincidencias por keywordSearch SIN versión detectada:")
                print("     son posibles CVE del producto, NO vulnerabilidades confirmadas.")
                print("     Confirmar build/parches del SO antes de clasificar el riesgo.")
            if riesgo["razon_puerto"]:
                print(f"  ℹ️  {riesgo['razon_puerto']}")
            for cve in cves:
                print(f"  {cve['emoji']} {cve['id']} | CVSS: {cve['score'] or 'N/A'} | {cve['severity']}")
                _fp_tag = " FP-manual(excluido)" if cve.get("manual_false_positive") else ""
                print(f"     [{cve.get('veredicto', '?')}/{cve.get('confianza', '?')}"
                      f" vía {cve.get('fuente', '?')}{_fp_tag}] https://nvd.nist.gov/vuln/detail/{cve['id']}")
            for alerta in riesgo["alertas"]:
                print(f"  {alerta}")

        for label, port, riesgo, version in sin_cves:
            if version:
                print(f"  ✅ Puerto {port} — {label} → sin CVEs (2015+)")
            else:
                # Sin versión no se puede concluir "limpio": la búsqueda fue genérica.
                print(f"  ⚠️  Puerto {port} — {label} → sin coincidencias CVE, pero")
                print("     sin versión detectada el resultado NO es concluyente (no equivale a limpio).")

        # ── 3. Clasificación del host ────────────────────────────
        host_info = clasificar_host(resultados)

        # ── 4. Resumen ───────────────────────────────────────────
        criticos = sum(
            1 for _, cves, _, _, _ in con_cves
            for cve in cves
            if cve.get("veredicto", "confirmado") == "confirmado"
            and cve["score"] and cve["score"] >= 7.0
        )

        print("\n" + "=" * 60)
        print(f"  📊 RESUMEN")
        print("=" * 60)
        print(f"  🎯 IP              : {ip}")
        print(f"  🔌 Servicios       : {len(services)}")
        print(f"  🚨 Con CVEs        : {len(con_cves)}")
        print(f"  ✅ Sin coincidencias CVE: {len(sin_cves)}")
        print(f"  📋 CVEs (2015+)    : {encontrados}")
        print(f"  🔴 CVEs críticas   : {criticos}")
        print(f"  📈 CVSS máximo     : {host_info['cvss_max']}")
        print(f"  📈 CVSS posible máx: {host_info.get('cvss_posible_max', 0)}")
        print("=" * 60)
        print(f"\n  🏠 NIVEL DE RIESGO DEL HOST: {host_info['nivel']}")
        print(f"  📌 Riesgo total    : {host_info['riesgo_total']}/30")
        print(f"  💡 Acción          : {host_info['accion']}")
        if any(not r.get("version_detectada") for r in resultados):
            print("  ⚠️  Lectura provisional: hay servicios sin versión detectada;")
            print("     las CVE por keywordSearch requieren confirmar build/parches del SO.")
        print("=" * 60)
        print(f"  👤 {CONTACTO['nombre']}")
        print(f"  🌐 {CONTACTO['portfolio']}")
        print("=" * 60)

        # ── 5. Exportar JSON ─────────────────────────────────────
        _conf = sum(r["riesgo"].get("cves_confirmadas", 0) for r in resultados)
        _pos = sum(r["riesgo"].get("cves_posibles", 0) for r in resultados)
        metricas = {
            **snapshot_metricas(),
            "duracion_segundos": round(time.time() - _t0, 2),
            "cves_totales": encontrados,
            "cves_confirmadas": _conf,
            "cves_posibles": _pos,
            "porcentaje_confirmadas": round(100 * _conf / encontrados, 1) if encontrados else 0.0,
        }
        archivo = exportar_reporte(ip, services, resultados, host_info,
                                   identity=identity, metricas=metricas)
        print(f"\n  📄 Reporte  : {archivo}")

        # ── 6. Inventario + diff (Fase 4) ────────────────────────
        if use_inventory:
            try:
                diff = InventoryStore().record_scan(
                    ip, {**identity, "cpe_candidates": cpe_candidates},
                    services, resultados,
                    {**metricas,
                     "started_at": datetime.fromtimestamp(
                         _t0, timezone.utc).isoformat(timespec="seconds")},
                    profile=profile,
                    report_path=archivo)
                print(f"  🗄️  Inventario: {len(diff['nuevos'])} nuevo(s), "
                      f"{diff['persistentes']} persistente(s), "
                      f"{len(diff['resueltos'])} resuelto(s)")
                for item in diff["nuevos"]:
                    print(f"     ➕ nuevo: puerto {item['puerto']} {item['cve']}")
                for item in diff["resueltos"]:
                    print(f"     ➖ resuelto: puerto {item['puerto']} {item['cve']}")
            except Exception as exc:
                print(f"  ⚠️  Inventario no disponible: {exc}")
        print(f"  💾 Caché    : cache_cve.json actualizado (TTL {CACHE_TTL_SECONDS // 3600}h)")
        _resumen_hosts.append({'ip': ip, 'servicios': len(services), 'confirmadas': _conf, 'posibles': _pos, 'metricas': metricas})

    # ── Resumen multihost + métricas (Fase 5) ─────────────────
    _dur_total = round(time.time() - _t_total, 2)
    _conf_t = sum(r["confirmadas"] for r in _resumen_hosts)
    _pos_t = sum(r["posibles"] for r in _resumen_hosts)
    _calls_t = sum(r["metricas"].get("nvd_calls", 0) for r in _resumen_hosts)
    print("\n" + "=" * 60)
    print("  📊 RESUMEN MULTIHOST")
    print("=" * 60)
    print(f"  🎯 Hosts procesados   : {len(_resumen_hosts)}")
    print(f"  ⏱️  Tiempo total       : {_dur_total}s"
          f" (promedio {round(_dur_total / max(1, len(_resumen_hosts)), 2)}s/host)")
    print(f"  🌐 Llamadas NVD       : {_calls_t}"
          f" (promedio {round(_calls_t / max(1, len(_resumen_hosts)), 2)}/host)")
    print(f"  ✅ CVE confirmadas    : {_conf_t} | posibles: {_pos_t}"
          f" | % confirmadas: {round(100 * _conf_t / max(1, _conf_t + _pos_t), 1)}%")
    if use_inventory:
        try:
            _st = InventoryStore().stats()
            print(f"  🗄️  Inventario        : {_st['hosts']} host(s),"
                  f" {_st['escaneos']} escaneo(s),"
                  f" falsos positivos manuales: {_st['falsos_positivos_manuales']}"
                  f" (tasa {_st['tasa_falsos_positivos_pct']}%)")
        except Exception as exc:
            print(f"  ⚠️  Sin stats de inventario: {exc}")
    print("=" * 60)

if __name__ == "__main__":
    main()
