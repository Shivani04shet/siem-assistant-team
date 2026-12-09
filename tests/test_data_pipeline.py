"""Offline validation tests for the SIEM sample dataset. Run from repo root."""
import csv
import json
import unittest
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
CSV_PATH = DATA / "logs (1).csv"
TRUTH_PATH = DATA / "ground_truth.json"
EXPECTED_FIELDS = {"timestamp", "host", "user", "src_ip", "event_type", "status", "message"}


class DatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with CSV_PATH.open(newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            cls.fields = set(reader.fieldnames or [])
            cls.rows = list(reader)
        cls.truth = json.loads(TRUTH_PATH.read_text(encoding="utf-8"))

    def test_csv_has_expected_columns(self):
        self.assertEqual(self.fields, EXPECTED_FIELDS)

    def test_dataset_has_420_events(self):
        self.assertEqual(len(self.rows), 420)
        self.assertEqual(self.truth["total_events"], len(self.rows))

    def test_required_values_are_not_empty(self):
        for index, row in enumerate(self.rows, start=2):
            for field in EXPECTED_FIELDS:
                self.assertTrue(row[field].strip(), f"CSV row {index}: empty {field}")

    def test_status_and_event_counts(self):
        statuses = Counter(row["status"] for row in self.rows)
        events = Counter(row["event_type"] for row in self.rows)
        self.assertEqual(statuses["failure"], 117)
        self.assertEqual(events["authentication_failed"], 117)
        self.assertEqual(events["authentication_success"], 183)

    def test_ground_truth_failed_login_total(self):
        failures = [r for r in self.rows if r["event_type"] == "authentication_failed"]
        self.assertEqual(len(failures), self.truth["total_failed_logins"])

    def test_brute_force_and_password_spray_ground_truth(self):
        failures = [r for r in self.rows if r["event_type"] == "authentication_failed"]
        counts = Counter(r["src_ip"] for r in failures)
        users = defaultdict(set)
        for row in failures:
            users[row["src_ip"]].add(row["user"])
        brute_force = sorted(ip for ip, count in counts.items() if count >= 20 and len(users[ip]) <= 2)
        password_spray = sorted(ip for ip, user_set in users.items() if len(user_set) >= 5)
        self.assertEqual(brute_force, sorted(self.truth["brute_force_ips"]))
        self.assertEqual(password_spray, sorted(self.truth["password_spraying_ips"]))

    def test_possible_compromise_ip_has_success_event(self):
        incident = self.truth["possible_compromise"]
        matches = [r for r in self.rows if r["src_ip"] == incident["src_ip"]
                   and r["user"] == incident["user"] and r["host"] == incident["host"]
                   and r["event_type"] == "authentication_success"]
        self.assertTrue(matches, "Ground-truth compromise has no matching successful login")


if __name__ == "__main__":
    unittest.main(verbosity=2)
