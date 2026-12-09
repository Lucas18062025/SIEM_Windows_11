"""Inventario persistente SQLite (Fase 4 del roadmap).

Guarda hosts, servicios y hallazgos entre escaneos y calcula el diff
(nuevos / persistentes / resueltos). Solo stdlib (``sqlite3``): sin servidor,
apto para un homelab/LAN de cientos de hosts.

CLI:
    python -m siem.inventory stats [--db RUTA]
    python -m siem.inventory fp CVE-XXXX-XXXX [--ip IP] [--db RUTA]
    python -m siem.inventory context <ip-o-hostname> [--db RUTA]
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

_SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY,
    ip TEXT NOT NULL UNIQUE,
    hostname TEXT DEFAULT '',
    os_name TEXT DEFAULT '',
    os_version TEXT DEFAULT '',
    os_build INTEGER,
    cpe_json TEXT DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    profile TEXT DEFAULT 'standard',
    duration_seconds REAL DEFAULT 0,
    nvd_calls INTEGER DEFAULT 0,
    cache_hits INTEGER DEFAULT 0,
    report_path TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    port INTEGER NOT NULL,
    proto TEXT DEFAULT '',
    service TEXT DEFAULT '',
    product TEXT DEFAULT '',
    version TEXT DEFAULT '',
    last_seen TEXT NOT NULL,
    UNIQUE(host_id, port, proto)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    service_id INTEGER REFERENCES services(id),
    port INTEGER NOT NULL,
    cve_id TEXT NOT NULL,
    score REAL,
    severity TEXT DEFAULT '',
    verdict TEXT DEFAULT 'posible',
    confidence TEXT DEFAULT 'baja',
    source TEXT DEFAULT 'keyword',
    status TEXT DEFAULT 'abierto',
    manual_false_positive INTEGER DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT,
    UNIQUE(host_id, port, cve_id)
);
CREATE INDEX IF NOT EXISTS idx_findings_host_status
    ON findings(host_id, status);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class InventoryStore:
    """Persistencia de inventario con diffs entre escaneos."""

    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        if db_path is None:
            db_path = Path(__file__).resolve().parent.parent / "inventory.db"
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.executescript(_SCHEMA)
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    # ── Escritura ────────────────────────────────────────────
    def record_scan(self, ip: str, identity: Dict[str, Any],
                    services: List[Dict[str, Any]],
                    resultados: List[Dict[str, Any]],
                    metricas: Dict[str, Any],
                    profile: str = "standard",
                    report_path: str = "") -> Dict[str, Any]:
        """Guarda un escaneo completo y devuelve el diff contra el anterior."""
        now = _now()
        with closing(self._connect()) as conn:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO hosts (ip, hostname, os_name, os_version, os_build,"
                " cpe_json, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(ip) DO UPDATE SET hostname=excluded.hostname,"
                " os_name=excluded.os_name, os_version=excluded.os_version,"
                " os_build=excluded.os_build, cpe_json=excluded.cpe_json,"
                " last_seen=excluded.last_seen",
                (ip, identity.get("hostname", ""), identity.get("os_name", ""),
                 identity.get("os_version", ""), identity.get("os_build"),
                 json.dumps(identity.get("cpe_candidates", []), ensure_ascii=False),
                 now, now))
            host_id = cur.execute(
                "SELECT id FROM hosts WHERE ip = ?", (ip,)).fetchone()["id"]
            cur.execute(
                "INSERT INTO scans (host_id, started_at, finished_at, profile,"
                " duration_seconds, nvd_calls, cache_hits, report_path)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (host_id, metricas.get("started_at", now), now, profile,
                 float(metricas.get("duracion_segundos", 0) or 0),
                 int(metricas.get("nvd_calls", 0) or 0),
                 int(metricas.get("cache_hits", 0) or 0), report_path))
            scan_id = cur.lastrowid

            service_ids: Dict[tuple, int] = {}
            for svc in services:
                cur.execute(
                    "INSERT INTO services (host_id, port, proto, service,"
                    " product, version, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT(host_id, port, proto) DO UPDATE SET"
                    " service=excluded.service, product=excluded.product,"
                    " version=excluded.version, last_seen=excluded.last_seen",
                    (host_id, int(svc["port"]), svc.get("proto", ""),
                     svc.get("service", ""), svc.get("product", ""),
                     svc.get("version", ""), now))
                # lastrowid no es confiable tras ON CONFLICT DO UPDATE: se relee.
                sid = cur.execute(
                    "SELECT id FROM services WHERE host_id = ? AND port = ?"
                    " AND proto = ?",
                    (host_id, int(svc["port"]), svc.get("proto", ""))).fetchone()
                service_ids[(int(svc["port"]), svc.get("proto", ""))] = (
                    sid["id"] if sid else None)

            abiertos = {
                (r["port"], r["cve_id"]): dict(r) for r in cur.execute(
                    "SELECT port, cve_id FROM findings"
                    " WHERE host_id = ? AND status = 'abierto'", (host_id,)
                ).fetchall()
            }
            actuales: Dict[tuple, Dict[str, Any]] = {}
            for res in resultados:
                port_res = int(res.get("port", res.get("puerto", 0)))
                for cve in res.get("cves", []):
                    key = (port_res, cve["id"])
                    actuales[key] = cve
                    cur.execute(
                        "INSERT INTO findings (host_id, service_id, port, cve_id,"
                        " score, severity, verdict, confidence, source, status,"
                        " first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,"
                        " 'abierto', ?, ?)"
                        " ON CONFLICT(host_id, port, cve_id) DO UPDATE SET"
                        " service_id=excluded.service_id, score=excluded.score,"
                        " severity=excluded.severity, verdict=excluded.verdict,"
                        " confidence=excluded.confidence, source=excluded.source,"
                        " status='abierto', resolved_at=NULL,"
                        " last_seen=excluded.last_seen",
                        (host_id, service_ids.get((port_res, "tcp")),
                         port_res, cve["id"], cve.get("score"),
                         cve.get("severity", ""), cve.get("veredicto", "posible"),
                         cve.get("confianza", "baja"), cve.get("fuente", "keyword"),
                         now, now))

            nuevos = [k for k in actuales if k not in abiertos]
            persistentes = [k for k in actuales if k in abiertos]
            resueltos = [k for k in abiertos if k not in actuales]
            for port, cve_id in resueltos:
                cur.execute(
                    "UPDATE findings SET status = 'resuelto', resolved_at = ?"
                    " WHERE host_id = ? AND port = ? AND cve_id = ?",
                    (now, host_id, port, cve_id))
            conn.commit()

        return {
            "scan_id": scan_id,
            "nuevos": [{"puerto": p, "cve": c} for p, c in nuevos],
            "persistentes": len(persistentes),
            "resueltos": [{"puerto": p, "cve": c} for p, c in resueltos],
        }

    def false_positive_cves(self, ip: str) -> set:
        """CVE_ids marcados FP manual para un host (para suprimirlas al re-escanear)."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT cve_id FROM findings WHERE manual_false_positive = 1"
                " AND host_id = (SELECT id FROM hosts WHERE ip = ?)",
                (ip,)).fetchall()
            return {r["cve_id"] for r in rows}

    def mark_false_positive(self, cve_id: str, ip: Optional[str] = None) -> int:
        """Marca manualmente un hallazgo como falso positivo. Devuelve filas."""
        with closing(self._connect()) as conn:
            if ip:
                cur = conn.execute(
                    "UPDATE findings SET manual_false_positive = 1"
                    " WHERE cve_id = ? AND host_id ="
                    " (SELECT id FROM hosts WHERE ip = ?)", (cve_id, ip))
            else:
                cur = conn.execute(
                    "UPDATE findings SET manual_false_positive = 1"
                    " WHERE cve_id = ?", (cve_id,))
            conn.commit()
            return cur.rowcount

    # ── Lectura ──────────────────────────────────────────────
    def _host_row(self, conn: sqlite3.Connection, ident: str) -> Optional[sqlite3.Row]:
        return conn.execute(
            "SELECT * FROM hosts WHERE ip = ? OR hostname = ?"
            " ORDER BY last_seen DESC LIMIT 1", (ident, ident)).fetchone()

    def get_context(self, identifiers: Iterable[str]) -> Optional[Dict[str, Any]]:
        """Contexto de riesgo para un host (Fase 6: alertas del monitor)."""
        with closing(self._connect()) as conn:
            host = None
            for ident in identifiers:
                if ident:
                    host = self._host_row(conn, ident)
                    if host:
                        break
            if not host:
                return None
            counts = conn.execute(
                "SELECT verdict, COUNT(*) AS n, MAX(score) AS mx FROM findings"
                " WHERE host_id = ? AND status = 'abierto'"
                " AND manual_false_positive = 0 GROUP BY verdict",
                (host["id"],)).fetchall()
            puertos = [r["port"] for r in conn.execute(
                "SELECT port FROM services WHERE host_id = ? ORDER BY port",
                (host["id"],)).fetchall()]
            por_veredicto = {r["verdict"]: r["n"] for r in counts}
            cvss_conf = max(
                (r["mx"] or 0 for r in counts if r["verdict"] == "confirmado"),
                default=0)
            return {
                "ip": host["ip"], "hostname": host["hostname"],
                "os": host["os_name"], "build": host["os_build"],
                "confirmadas": por_veredicto.get("confirmado", 0),
                "posibles": por_veredicto.get("posible", 0),
                "cvss_max_confirmado": cvss_conf,
                "puertos": puertos,
                "ultimo_escaneo": host["last_seen"],
            }

    def stats(self) -> Dict[str, Any]:
        """Métricas acumuladas: confirmadas vs posibles, FP manuales, costos."""
        with closing(self._connect()) as conn:
            def _scalar(sql: str) -> Any:
                row = conn.execute(sql).fetchone()
                return row[0] if row else 0

            abiertas = _scalar(
                "SELECT COUNT(*) FROM findings WHERE status = 'abierto'")
            confirmadas = _scalar(
                "SELECT COUNT(*) FROM findings WHERE status = 'abierto'"
                " AND verdict = 'confirmado' AND manual_false_positive = 0")
            posibles = _scalar(
                "SELECT COUNT(*) FROM findings WHERE status = 'abierto'"
                " AND verdict != 'confirmado' AND manual_false_positive = 0")
            total_hist = _scalar("SELECT COUNT(*) FROM findings")
            fps = _scalar(
                "SELECT COUNT(*) FROM findings WHERE manual_false_positive = 1")
            return {
                "hosts": _scalar("SELECT COUNT(*) FROM hosts"),
                "escaneos": _scalar("SELECT COUNT(*) FROM scans"),
                "hallazgos_abiertos": abiertas,
                "confirmadas": confirmadas,
                "posibles": posibles,
                "porcentaje_confirmadas": (
                    round(100 * confirmadas / (confirmadas + posibles), 1)
                    if (confirmadas + posibles) else 0.0),
                "falsos_positivos_manuales": fps,
                "tasa_falsos_positivos_pct": (
                    round(100 * fps / total_hist, 1) if total_hist else 0.0),
                "duracion_promedio_s": round(_scalar(
                    "SELECT AVG(duration_seconds) FROM scans") or 0, 2),
                "nvd_calls_promedio": round(_scalar(
                    "SELECT AVG(nvd_calls) FROM scans") or 0, 2),
            }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="siem.inventory")
    parser.add_argument("--db", default=None, help="Ruta a inventory.db")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("stats")
    p_fp = sub.add_parser("fp", help="Marcar falso positivo manual")
    p_fp.add_argument("cve_id")
    p_fp.add_argument("--ip", default=None)
    p_ctx = sub.add_parser("context", help="Contexto de riesgo de un host")
    p_ctx.add_argument("ident")
    args = parser.parse_args(argv)

    store = InventoryStore(args.db)
    if args.cmd == "stats":
        print(json.dumps(store.stats(), ensure_ascii=False, indent=2))
    elif args.cmd == "fp":
        n = store.mark_false_positive(args.cve_id, args.ip)
        print(f"Marcados {n} hallazgo(s) como falso positivo manual.")
        if not n:
            return 1
    elif args.cmd == "context":
        ctx = store.get_context([args.ident])
        print(json.dumps(ctx, ensure_ascii=False, indent=2) if ctx
              else "Sin datos de inventario para ese host.")
        return 0 if ctx else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
