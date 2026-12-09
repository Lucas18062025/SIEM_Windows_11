"""Evaluador de aplicabilidad CPE de la NVD — lógica pura (Fase 2 del roadmap).

La NVD publica en cada CVE el árbol ``configurations`` con ``cpeMatch``
(vulnerable sí/no, criteria CPE 2.3 y rangos de versión). Este módulo decide,
dado un conjunto de CPE candidatos del objetivo, si la CVE aplica, sin red.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional


def parse_cpe(cpe: str) -> Dict[str, str]:
    """Parte un CPE 2.3 en campos vendor/product/version/..."""
    parts = cpe.split(":")
    # Formato: cpe:2.3:<part>:<vendor>:<product>:<version>:<7 atributos más>
    keys = ["part", "vendor", "product", "version",
            "update", "edition", "language", "sw_edition", "target_sw",
            "target_hw", "other"]
    out: Dict[str, str] = {k: "*" for k in keys}
    for i, key in enumerate(keys):
        idx = i + 2  # saltear el prefijo "cpe" y "2.3"
        if idx < len(parts):
            out[key] = parts[idx].lower()
    return out


def _norm_segment(seg: str) -> int:
    m = re.search(r"\d+", seg)
    return int(m.group()) if m else 0


def compare_version(a: str, b: str) -> int:
    """Compara versiones punteadas numéricamente; devuelve -1, 0 o 1."""
    pa = [_norm_segment(s) for s in str(a).split(".")]
    pb = [_norm_segment(s) for s in str(b).split(".")]
    width = max(len(pa), len(pb))
    pa += [0] * (width - len(pa))
    pb += [0] * (width - len(pb))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


def _in_range(version: str, match: Dict[str, Any]) -> bool:
    """Verifica la versión contra los campos de rango de un cpeMatch."""
    if version in ("", "*"):
        return True
    start_inc = match.get("versionStartIncluding")
    start_exc = match.get("versionStartExcluding")
    end_inc = match.get("versionEndIncluding")
    end_exc = match.get("versionEndExcluding")
    if start_inc and compare_version(version, str(start_inc)) < 0:
        return False
    if start_exc and compare_version(version, str(start_exc)) <= 0:
        return False
    if end_inc and compare_version(version, str(end_inc)) > 0:
        return False
    if end_exc and compare_version(version, str(end_exc)) >= 0:
        return False
    return True


def _match_applies(match: Dict[str, Any], candidates: List[Dict[str, str]]) -> Optional[Dict[str, Any]]:
    """Devuelve el detalle si este cpeMatch vulnerable matchea algún candidato."""
    if not match.get("vulnerable", True):
        return None
    crit = parse_cpe(str(match.get("criteria", "")))
    for cand in candidates:
        cp = parse_cpe(cand["cpe"])
        if crit["vendor"] not in ("*", cp["vendor"]) and cp["vendor"] != "*":
            continue
        if crit["product"] not in ("*", cp["product"]) and cp["product"] != "*":
            continue
        cand_ver = cp["version"]
        has_range = any(match.get(k) for k in (
            "versionStartIncluding", "versionStartExcluding",
            "versionEndIncluding", "versionEndExcluding"))
        if crit["version"] not in ("*", "") and cand_ver != "*":
            if has_range:
                if not _in_range(cand_ver, match):
                    continue
            elif compare_version(cand_ver, crit["version"]) != 0:
                continue
        elif has_range and cand_ver != "*" and not _in_range(cand_ver, match):
            continue
        return {
            "criteria": match.get("criteria", ""),
            "candidate": cand["cpe"],
            "especificidad": cand.get("especificidad", "generica"),
            "rango": {
                "versionStartIncluding": match.get("versionStartIncluding"),
                "versionStartExcluding": match.get("versionStartExcluding"),
                "versionEndIncluding": match.get("versionEndIncluding"),
                "versionEndExcluding": match.get("versionEndExcluding"),
            },
        }
    return None


def _eval_node(node: Dict[str, Any], candidates: List[Dict[str, str]],
               hits: List[Dict[str, Any]]) -> bool:
    values: List[bool] = []
    for child in node.get("children", []) or []:
        values.append(_eval_node(child, candidates, hits))
    for match in node.get("cpeMatch", []) or []:
        hit = _match_applies(match, candidates)
        if hit:
            hits.append(hit)
            values.append(True)
        else:
            values.append(False)
    if not values:
        return False
    result = all(values) if str(node.get("operator", "OR")).upper() == "AND" else any(values)
    if node.get("negate"):
        result = not result
    return result


def evaluate_cve(cve_record: Dict[str, Any], candidates: List[Dict[str, str]]) -> Dict[str, Any]:
    """Evalúa un registro CVE de la NVD contra los CPE candidatos.

    Returns:
        ``{aplica, criteria, candidate, rango, especificidad, motivo}``.
    """
    hits: List[Dict[str, Any]] = []
    aplica = False
    for config in cve_record.get("configurations", []) or []:
        for node in config.get("nodes", []) or []:
            if _eval_node(node, candidates, hits):
                aplica = True
    if aplica and hits:
        first = hits[0]
        return {
            "aplica": True,
            "criteria": first["criteria"],
            "candidate": first["candidate"],
            "rango": first["rango"],
            "especificidad": first["especificidad"],
            "motivo": "CPE candidato dentro de la configuración vulnerable de la NVD",
        }
    return {
        "aplica": False,
        "criteria": "",
        "candidate": "",
        "rango": {},
        "especificidad": "",
        "motivo": "ningún CPE candidato matchea la configuración vulnerable",
    }
