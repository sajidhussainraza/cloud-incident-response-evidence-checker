import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cloud_incident_response_evidence_checker as m

ROOT = Path(__file__).resolve().parents[1]


def full_source(t, **over):
    s = {"type": t, "enabled": True, "retention_days": 400, "immutable": True,
         "centralized": True, "time_synchronized": True, "coverage_percent": 100,
         "last_verified_days_ago": 7, "owner": "ir-team"}
    s.update(over)
    return s


def full_estate():
    return {"name": "test estate", "provider": "aws",
            "sources": [full_source(t) for t in m.CATALOG]}


class TestScoring(unittest.TestCase):
    def test_full_estate_scores_100(self):
        r = m.analyze(full_estate())
        self.assertEqual(r["score"], 100.0)
        self.assertEqual(r["verdict"], "READY")
        self.assertEqual(r["findings"], [])

    def test_empty_sources_scores_zero_blind(self):
        r = m.analyze({"sources": []})
        self.assertEqual(r["score"], 0.0)
        self.assertEqual(r["verdict"], "BLIND")
        self.assertEqual(r["evidence_present"], 0)

    def test_missing_critical_is_critical_finding(self):
        data = full_estate()
        data["sources"] = [s for s in data["sources"] if s["type"] != "cloud_audit_log"]
        r = m.analyze(data)
        crit = [f for f in r["findings"] if f["severity"] == "critical"]
        self.assertEqual([f["evidence_type"] for f in crit], ["cloud_audit_log"])

    def test_disabled_source_counts_as_missing(self):
        data = full_estate()
        for s in data["sources"]:
            if s["type"] == "edr_telemetry":
                s["enabled"] = False
        r = m.analyze(data)
        self.assertIn("edr_telemetry", r["gaps_by_phase"]["detection"]["missing"])

    def test_partial_coverage_lowers_score_and_flags(self):
        data = full_estate()
        for s in data["sources"]:
            if s["type"] == "storage_access_log":
                s["coverage_percent"] = 40
        r = m.analyze(data)
        self.assertLess(r["score"], 100)
        self.assertTrue(any("Partial coverage" in f["title"] for f in r["findings"]))

    def test_short_retention_flagged(self):
        data = full_estate()
        data["sources"][0]["retention_days"] = 14
        r = m.analyze(data)
        self.assertTrue(any("Short retention" in f["title"] for f in r["findings"]))

    def test_not_immutable_flagged_high(self):
        data = full_estate()
        data["sources"][0]["immutable"] = False
        r = m.analyze(data)
        f = [x for x in r["findings"] if "not immutable" in x["title"]]
        self.assertEqual(f[0]["severity"], "high")

    def test_stale_verification_flagged(self):
        data = full_estate()
        data["sources"][0]["last_verified_days_ago"] = 200
        r = m.analyze(data)
        self.assertTrue(any("not verified recently" in f["title"] for f in r["findings"]))

    def test_gaps_by_phase_covers_all_phases(self):
        r = m.analyze({"sources": []})
        self.assertEqual(set(r["gaps_by_phase"]), set(m.PHASES))
        self.assertIn("backup_snapshot_catalog", r["gaps_by_phase"]["recovery"]["missing"])

    def test_every_finding_has_mitre_and_fix(self):
        r = m.analyze({"sources": []})
        for f in r["findings"]:
            self.assertTrue(f["mitre_attack_cloud"])
            self.assertTrue(f["fix"])

    def test_components_sum_to_score(self):
        r = m.analyze(full_estate())
        self.assertAlmostEqual(sum(r["components"].values()), r["score"], places=1)

    def test_grade_boundaries(self):
        self.assertEqual(m.grade(90), "A"); self.assertEqual(m.grade(75), "B")
        self.assertEqual(m.grade(60), "C"); self.assertEqual(m.grade(40), "D")
        self.assertEqual(m.grade(39), "F")


class TestValidation(unittest.TestCase):
    def test_unknown_type_rejected(self):
        with self.assertRaises(m.InputError):
            m.analyze({"sources": [{"type": "nope", "enabled": True}]})

    def test_duplicate_type_rejected(self):
        with self.assertRaises(m.InputError):
            m.analyze({"sources": [full_source("dns_query_log"), full_source("dns_query_log")]})

    def test_unknown_field_rejected(self):
        s = full_source("dns_query_log"); s["surprise"] = 1
        with self.assertRaises(m.InputError):
            m.analyze({"sources": [s]})

    def test_coverage_out_of_range_rejected(self):
        with self.assertRaises(m.InputError):
            m.analyze({"sources": [full_source("dns_query_log", coverage_percent=140)]})

    def test_enabled_must_be_bool(self):
        with self.assertRaises(m.InputError):
            m.analyze({"sources": [full_source("dns_query_log", enabled="yes")]})

    def test_sources_must_be_list(self):
        with self.assertRaises(m.InputError):
            m.analyze({"sources": {}})


class TestCli(unittest.TestCase):
    def run_cli(self, data, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(data, fh); path = fh.name
        return subprocess.run([sys.executable, str(ROOT / "cloud_incident_response_evidence_checker.py"),
                               path, *extra], capture_output=True, text=True)

    def test_cli_text(self):
        p = self.run_cli(full_estate())
        self.assertEqual(p.returncode, 0)
        self.assertIn("READY", p.stdout)

    def test_cli_json_and_csv(self):
        p = self.run_cli({"sources": []}, "--format", "json")
        self.assertEqual(json.loads(p.stdout)["score"], 0.0)
        p = self.run_cli({"sources": []}, "--format", "csv")
        self.assertTrue(p.stdout.startswith("severity,evidence_type,phase"))

    def test_cli_fail_below(self):
        self.assertEqual(self.run_cli({"sources": []}, "--fail-below", "60").returncode, 1)
        self.assertEqual(self.run_cli(full_estate(), "--fail-below", "60").returncode, 0)

    def test_cli_missing_file_exit_2(self):
        p = subprocess.run([sys.executable, str(ROOT / "cloud_incident_response_evidence_checker.py"),
                            "/nonexistent.json"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)

    def test_examples_exist_and_score_in_order(self):
        scores = {}
        for name in ("strong", "mixed", "weak"):
            data = json.loads((ROOT / "examples" / f"sample-{name}.json").read_text())
            scores[name] = m.analyze(data)["score"]
        self.assertGreater(scores["strong"], scores["mixed"])
        self.assertGreater(scores["mixed"], scores["weak"])


if __name__ == "__main__":
    unittest.main()
