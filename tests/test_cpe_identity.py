"""Tests Fases 1-3: identidad, evaluador CPE y scoring por confianza."""

import sys
import unittest

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

import vuln_hp
from siem.cpe_matcher import compare_version, evaluate_cve
from siem.identity import (
    build_cpe_candidates,
    parse_smb_protocols,
    windows_cpe_version,
)

WIN1909 = {"cpe": "cpe:2.3:o:microsoft:windows_10:1909:*:*:*:*:*:*:*",
           "especificidad": "exacta", "source": "os-detectado"}


def _cve(criteria, **rangos):
    match = {"criteria": criteria, "vulnerable": True}
    match.update(rangos)
    return {"configurations": [{"nodes": [{
        "operator": "OR", "negate": False, "cpeMatch": [match]}]}]}


class TestCpeMatcher(unittest.TestCase):
    def test_compare_version(self):
        self.assertLess(compare_version("2.4.49", "2.4.50"), 0)
        self.assertEqual(compare_version("1909", "1909.0"), 0)

    def test_rango_end_excluding(self):
        cve = _cve("cpe:2.3:a:apache:httpd:*:*:*:*:*:*:*:*",
                   versionEndExcluding="2.4.50")
        cand = [{"cpe": "cpe:2.3:a:apache:httpd:2.4.49:*:*:*:*:*:*:*",
                 "especificidad": "exacta"}]
        self.assertTrue(evaluate_cve(cve, cand)["aplica"])
        cand2 = [{"cpe": "cpe:2.3:a:apache:httpd:2.4.50:*:*:*:*:*:*:*",
                  "especificidad": "exacta"}]
        self.assertFalse(evaluate_cve(cve, cand2)["aplica"])

    def test_release_no_afectada(self):
        cve = _cve("cpe:2.3:o:microsoft:windows_10:1511:*:*:*:*:*:*:*")
        self.assertFalse(evaluate_cve(cve, [WIN1909])["aplica"])

    def test_no_vulnerable_ignorado(self):
        cve = _cve("cpe:2.3:o:microsoft:windows_10:1909:*:*:*:*:*:*:*")
        cve["configurations"][0]["nodes"][0]["cpeMatch"][0]["vulnerable"] = False
        self.assertFalse(evaluate_cve(cve, [WIN1909])["aplica"])


class TestIdentity(unittest.TestCase):
    def test_build_a_release(self):
        self.assertEqual(windows_cpe_version("Windows 10 Pro", 19045), "22H2")
        self.assertEqual(windows_cpe_version("Windows 10 Pro", 18363), "1909")
        self.assertEqual(windows_cpe_version("Windows 11 Pro", 22631), "23H2")
        self.assertEqual(windows_cpe_version("Windows Server 2019", 17763), "2019")

    def test_candidatos_windows_1809(self):
        identity = {"os_name": "Windows 10", "os_build": 17763}
        cands = build_cpe_candidates(identity, [
            {"service": "microsoft-ds", "product": "", "version": ""}])
        cpes = [c["cpe"] for c in cands]
        self.assertIn("cpe:2.3:o:microsoft:windows_10:1809:*:*:*:*:*:*:*:*", cpes)

    def test_protocols_solo_seccion_smb(self):
        out = ("Nmap scan report for 192.168.100.50 (7.98)\n"
               "| smb-protocols:\n|   dialects:\n|     2.0.2\n|     3.1.1\n")
        self.assertEqual(parse_smb_protocols(out), ["2.0.2", "3.1.1"])

    def test_candidato_apache(self):
        cands = build_cpe_candidates({}, [
            {"service": "http", "product": "Apache httpd", "version": "2.4.49"}])
        self.assertEqual(cands[0]["cpe"],
                         "cpe:2.3:a:apache:httpd:2.4.49:*:*:*:*:*:*:*:*")


class TestScoringConfianza(unittest.TestCase):
    def test_posible_no_suma_peso_cvss(self):
        cves = [{"score": 9.8, "veredicto": "posible", "confianza": "baja"}]
        riesgo = vuln_hp.calcular_riesgo(445, cves)
        self.assertEqual(riesgo["score"], 3)  # solo peso del puerto
        self.assertEqual(riesgo["score_cvss"], 0)
        self.assertEqual(riesgo["score_cvss_posible"], 9.8)
        self.assertEqual(riesgo["cves_posibles"], 1)

    def test_fp_manual_excluido_del_conteo(self):
        cves = [{"score": 8.8, "veredicto": "posible", "confianza": "baja",
                 "manual_false_positive": True}]
        riesgo = vuln_hp.calcular_riesgo(135, cves)
        self.assertEqual(riesgo["cves_posibles"], 0)
        self.assertEqual(riesgo["score_cvss_posible"], 0)

    def test_confirmada_suma_como_antes(self):
        cves = [{"score": 9.8, "veredicto": "confirmado", "confianza": "alta"}]
        self.assertEqual(vuln_hp.calcular_riesgo(445, cves)["score"], 6)

    def test_host_50_no_es_alto_sin_evidencia(self):
        """Criterio de aceptación: 135/139/445 con CVEs posibles ≠ ALTO."""
        resultados = [
            {"riesgo": vuln_hp.calcular_riesgo(
                135, [{"score": 8.8, "veredicto": "posible", "confianza": "baja"}])},
            {"riesgo": vuln_hp.calcular_riesgo(139, [])},
            {"riesgo": vuln_hp.calcular_riesgo(445, [])},
        ]
        info = vuln_hp.clasificar_host(resultados)
        self.assertNotIn("ALTO", info["nivel"])
        self.assertEqual(info["cvss_max"], 0)
        self.assertEqual(info["cvss_posible_max"], 8.8)


if __name__ == "__main__":
    unittest.main()
