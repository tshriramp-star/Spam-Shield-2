import os
import tempfile
import unittest
from pathlib import Path

from backend.database.store import Store
from backend.security.engine import analyze_url
from backend import main


class EngineTests(unittest.TestCase):
    def test_suspicious_url_indicators_are_explained(self):
        result = analyze_url("http://paypa1.com/verify/account")
        self.assertGreaterEqual(result["risk_score"], 30)
        self.assertTrue(result["reasons"])
        self.assertIn("recommended_action", result)

    def test_no_indicator_is_not_called_safe(self):
        result = analyze_url("https://example.org/")
        self.assertEqual(result["verdict"], "no_configured_indicators")
        self.assertIn("not a safety guarantee", result["reasons"][0])

    def test_invalid_schemes_rejected(self):
        self.assertEqual(analyze_url("file:///etc/passwd")["risk_level"], "high")


class StoreTests(unittest.TestCase):
    def test_advanced_domain_indicators_are_explained(self):
        punycode_result = analyze_url("https://xn--pple-43d.com/login")
        self.assertTrue(any("punycode" in reason.lower() or "international" in reason.lower() for reason in punycode_result["reasons"]))
        self.assertGreater(analyze_url("https://127.0.0.1/login")["risk_score"], 0)
        long_url = "https://example.org/" + ("a" * 220)
        result = analyze_url(long_url)
        self.assertTrue(any("long" in reason.lower() for reason in result["reasons"]))
        query_result = analyze_url("https://example.org/?redirect=https://evil.example&continue=https://evil.example")
        self.assertTrue(any("redirect" in reason.lower() or "query" in reason.lower() for reason in query_result["reasons"]))

    def test_whitelist_and_statistics_persist(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "test.db"))
            store.add_whitelist("example.org")
            self.assertTrue(store.is_whitelisted("shop.example.org"))
            store.insert_event("tracker_blocked", "https://tracker.test", "tracker.test", 0, "Rule matched", "Blocked")
            store.insert_event("tracker_detected", "https://tracker.test", "tracker.test", 0, "Rule detected", "Detected")
            store.insert_event("tracker_allowed", "https://tracker.test", "tracker.test", 0, "Allowlist matched", "Allowed")
            self.assertEqual(store.statistics()["trackers_blocked"], 1)
            summary = store.tracker_statistics()
            self.assertEqual(summary["blocked"], 1)
            self.assertEqual(summary["detected"], 1)
            self.assertEqual(summary["allowed"], 1)

    def test_backup_and_health_check(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(str(Path(directory) / "test.db"))
            store.insert_event("popup_blocked", "http://localhost", "localhost", 10, "Test", "Blocked")
            backup = Path(directory) / "backup.db"
            self.assertTrue(store.health_check())
            self.assertEqual(store.backup(str(backup)), str(backup))
            restored = Store(str(backup))
            self.assertEqual(restored.statistics()["popup_attempts_blocked"], 1)


class TokenTests(unittest.TestCase):
    def test_persistent_token_and_restricted_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".api-token"
            os.environ.pop("SPAM_SHIELD_API_TOKEN", None)
            old_path = main.TOKEN_PATH
            main.TOKEN_PATH = path
            try:
                first = main.load_token()
                second = main.load_token()
                self.assertEqual(first, second)
                self.assertGreaterEqual(len(first), 32)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            finally:
                main.TOKEN_PATH = old_path


if __name__ == "__main__":
    unittest.main()