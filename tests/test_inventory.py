"""Tests Fase 4: inventario SQLite, diffs, FP manual y stats."""

import sys
import tempfile
import unittest
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from siem.inventory import InventoryStore

SERVICES = [{"port": 445, "proto": "tcp", "service": "microsoft-ds",
             "product": "", "version": ""}]


def _resultados(cve_ids):
    return [{"puerto": 445,
             "cves": [{"id": c, "score": 9.8, "severity": "CRÍTICO/ALTO",
                       "veredicto": "confirmado", "confianza": "alta",
                       "fuente": "cpe"} for c in cve_ids],
             "riesgo": {"score": 6, "score_cvss": 9.8,
                         "score_cvss_posible": 0, "cves_confirmadas": len(cve_ids),
                         "cves_posibles": 0}}]


class TestInventory(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = InventoryStore(Path(self._tmp.name) / "inv.db")

    def tearDown(self):
        self._tmp.cleanup()

    def _scan(self, cve_ids):
        return self.store.record_scan(
            "192.168.100.50", {"os_name": "Windows 11", "os_build": 22631},
            SERVICES, _resultados(cve_ids),
            {"duracion_segundos": 12.5, "nvd_calls": 3, "cache_hits": 1})

    def test_diff_nuevo_persistente_resuelto(self):
        d1 = self._scan(["CVE-2030-0001"])
        self.assertEqual(len(d1["nuevos"]), 1)

        d2 = self._scan(["CVE-2030-0001", "CVE-2030-0002"])
        self.assertEqual(d2["persistentes"], 1)
        self.assertEqual([n["cve"] for n in d2["nuevos"]], ["CVE-2030-0002"])

        d3 = self._scan(["CVE-2030-0002"])
        self.assertEqual([r["cve"] for r in d3["resueltos"]], ["CVE-2030-0001"])

    def test_stats_y_contexto(self):
        self._scan(["CVE-2030-0001"])
        stats = self.store.stats()
        self.assertEqual(stats["hosts"], 1)
        self.assertEqual(stats["confirmadas"], 1)
        self.assertEqual(stats["porcentaje_confirmadas"], 100.0)
        self.assertEqual(stats["nvd_calls_promedio"], 3.0)

        ctx = self.store.get_context(["192.168.100.50"])
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx["confirmadas"], 1)
        self.assertEqual(ctx["puertos"], [445])
        self.assertIsNone(self.store.get_context(["10.9.9.9"]))

    def test_falso_positivo_manual(self):
        self._scan(["CVE-2030-0001", "CVE-2030-0002"])
        n = self.store.mark_false_positive("CVE-2030-0002", "192.168.100.50")
        self.assertEqual(n, 1)
        self.assertEqual(
            self.store.false_positive_cves("192.168.100.50"), {"CVE-2030-0002"})
        stats = self.store.stats()
        self.assertEqual(stats["falsos_positivos_manuales"], 1)
        self.assertEqual(stats["confirmadas"], 1)  # la FP no cuenta
        self.assertGreater(stats["tasa_falsos_positivos_pct"], 0)


class TestMonitorContext(unittest.TestCase):
    """Fase 6: el monitor adjunta contexto sin escribir la NVD."""

    def test_contexto_desde_inventario(self):
        import socket
        import tempfile as _tf
        from pathlib import Path as _P

        from siem.config import SIEMConfig
        from siem.event_processor import EventProcessor
        from siem.log_manager import LogManager
        from siem.notifier import TelegramNotifier

        with _tf.TemporaryDirectory() as tmp:
            db = _P(tmp) / "inv.db"
            store = InventoryStore(db)
            local_ip = socket.gethostbyname(socket.gethostname())
            store.record_scan(
                local_ip, {"os_name": "Windows 11"}, SERVICES,
                _resultados(["CVE-2030-0001"]),
                {"duracion_segundos": 1, "nvd_calls": 0, "cache_hits": 0})

            cfg = SIEMConfig()
            cfg.inventory_context_enabled = True
            cfg.inventory_db_path = db
            proc = EventProcessor(cfg, TelegramNotifier(cfg), LogManager(cfg))
            texto = proc._inventory_context()
            self.assertIn("1 CVE confirmada", texto)
            self.assertIn("445", texto)

            cfg.inventory_context_enabled = False
            self.assertEqual(proc._inventory_context(), "")


if __name__ == "__main__":
    unittest.main()
