"""Identidad del objetivo: fusión de evidencias → CPE candidates (Fase 1).

Combina banner de servicio, scripts SMB seguros y huella de SO de nmap en una
identidad con fuentes y precisión. Es heurístico a propósito: cada candidato
lleva ``especificidad`` (exacta/generica) para que la Fase 2 decida confianza.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

# Builds de Windows → release. Fuente: releases públicas de Microsoft.
_WIN10_BUILDS = {
    10240: "1507", 14393: "1607", 15063: "1703", 16299: "1709",
    17134: "1803", 17763: "1809", 18362: "1903", 18363: "1909",
    19041: "2004", 19042: "20H2", 19043: "21H1", 19044: "21H2", 19045: "22H2",
}
_WIN11_BUILDS = {22000: "21H2", 22621: "22H2", 22631: "23H2", 26100: "24H2", 26200: "25H2"}
_SERVER_BUILDS = {14393: "2016", 17763: "2019", 20348: "2022", 26100: "2025"}


def windows_cpe_version(os_name: str, build: int | None) -> str:
    """Traduce (nombre de SO, build) a la versión CPE de release de Windows."""
    if not build:
        return "*"
    name = (os_name or "").lower()
    if "server" in name:
        return _SERVER_BUILDS.get(int(build), "*")
    if "windows 11" in name or int(build) >= 22000 and int(build) not in _WIN10_BUILDS:
        if int(build) in _WIN11_BUILDS:
            return _WIN11_BUILDS[int(build)]
        if int(build) in _SERVER_BUILDS and "server" in name:
            return _SERVER_BUILDS[int(build)]
    return _WIN10_BUILDS.get(int(build), _WIN11_BUILDS.get(int(build), "*"))


def parse_smb_os_discovery(output: str) -> Dict[str, Any]:
    """Extrae SO/build del output de ``smb-os-discovery`` (si lo trae)."""
    out: Dict[str, Any] = {"os_name": "", "os_build": None}
    m = re.search(r"OS:\s*([^;\n]+)", output or "")
    if m:
        out["os_name"] = m.group(1).strip()
    m = re.search(r"\(build\s+(\d+)\)", output or "")
    if m:
        out["os_build"] = int(m.group(1))
    return out


def parse_smb_protocols(output: str) -> List[str]:
    """Extrae dialectos solo de la sección ``smb-protocols:`` del output."""
    text = output or ""
    idx = text.find("smb-protocols:")
    if idx < 0:
        return []
    segment = text[idx:]
    end = segment.find("\n|_")
    if end >= 0:
        line_end = segment.find("\n", end + 1)
        segment = segment[:line_end] if line_end >= 0 else segment
    found = re.findall(r"\b([123]\.\d+(?:\.\d+)?)\b", segment)
    return found


def smb_implies_windows(dialects: List[str]) -> Dict[str, Any]:
    """Dialectos SMB altos implican Windows moderno (señal débil, no exacta)."""
    if not dialects:
        return {"os_name": "", "sources": []}
    def _tup(d: str) -> tuple:
        return tuple(int(x) for x in d.split("."))
    top = max(dialects, key=_tup)
    if _tup(top) >= (3, 1, 1):
        return {"os_name": "Windows 10/Server 2016+", "sources": ["smb-protocols 3.1.1"]}
    if _tup(top) >= (2, 0):
        return {"os_name": "Windows (SMBv2+)", "sources": [f"smb-protocols {top}"]}
    return {"os_name": "", "sources": []}


# servicio/producto banner → (vendor, product) CPE de aplicación
_SERVICE_CPE: Dict[str, tuple] = {
    "apache httpd": ("apache", "httpd"),
    "apache http": ("apache", "httpd"),
    "nginx": ("nginx", "nginx"),
    "openssl": ("openssl", "openssl"),
    "openssh": ("openbsd", "openssh"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "internet information services": ("microsoft", "internet_information_services"),
}


def _windows_generic_candidate(source: str) -> Dict[str, str]:
    return {
        "cpe": "cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*",
        "especificidad": "generica",
        "source": source,
    }


def build_cpe_candidates(identity: Dict[str, Any],
                         services: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Construye candidatos CPE desde la identidad fusionada + servicios."""
    candidates: List[Dict[str, str]] = []
    seen: set = set()

    def _add(cpe: str, espec: str, source: str) -> None:
        if cpe not in seen:
            seen.add(cpe)
            candidates.append({"cpe": cpe, "especificidad": espec, "source": source})

    os_name = str(identity.get("os_name", ""))
    build = identity.get("os_build")
    if os_name:
        ver = windows_cpe_version(os_name, int(build) if build else None)
        if "server" in os_name.lower():
            _add(f"cpe:2.3:o:microsoft:windows_server:{ver}:*:*:*:*:*:*:*:*",
                 "exacta" if ver != "*" else "generica", "os-detectado")
        elif ver != "*":
            _add(f"cpe:2.3:o:microsoft:windows_10:{ver}:*:*:*:*:*:*:*:*",
                 "exacta", "os-detectado")
            if int(build or 0) >= 22000:
                _add(f"cpe:2.3:o:microsoft:windows_11:{ver}:*:*:*:*:*:*:*:*",
                     "exacta", "os-detectado")
        else:
            _add("cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*", "generica", "os-detectado")

    for svc in services:
        product = str(svc.get("product", "")).lower()
        service = str(svc.get("service", "")).lower()
        version = str(svc.get("version", "")).strip()
        text = f"{product} {service}"
        if "microsoft windows rpc" in text or "msrpc" == service or service in (
                "microsoft-ds", "netbios-ssn") or "netbios" in text:
            cand = _windows_generic_candidate(f"servicio:{service}")
            if cand["cpe"] not in seen:
                seen.add(cand["cpe"])
                candidates.append(cand)
            continue
        for key, (vendor, prod) in _SERVICE_CPE.items():
            if key in text:
                ver = version.split()[0] if version else "*"
                _add(f"cpe:2.3:a:{vendor}:{prod}:{ver}:*:*:*:*:*:*:*:*",
                     "exacta" if ver != "*" else "generica", f"servicio:{service}")
                break
    return candidates
