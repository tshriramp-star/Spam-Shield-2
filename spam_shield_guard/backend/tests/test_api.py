import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend import main
from backend.database.store import Store


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        main.store = Store(str(Path(self.temp.name) / "api.db"))
        main.API_TOKEN = "test-token"
        main.request_times.clear()
        self.client = TestClient(main.app)
        self.auth = {"Authorization": "Bearer test-token"}

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def test_status_and_empty_statistics_are_real(self):
        self.assertEqual(self.client.get("/api/status").json()["service"], "running")
        stats = self.client.get("/api/statistics").json()
        self.assertEqual(stats["events_total"], 0)
        self.assertEqual(stats["total_blocked_requests"], 0)

    def test_privileged_routes_require_authentication(self):
        response = self.client.get("/api/events")
        self.assertEqual(response.status_code, 401)
        response = self.client.post("/api/control", json={"enabled": False})
        self.assertEqual(response.status_code, 401)

    def test_extension_event_reporting_persists_only_origin(self):
        response = self.client.post("/api/events", headers=self.auth, json={
            "category": "popup_blocked", "url": "https://shop.example/path?secret=1",
            "risk_score": 10, "reason": "Script popup prevented", "action": "Blocked"
        })
        self.assertEqual(response.status_code, 201)
        event = self.client.get("/api/events", headers=self.auth).json()["events"][0]
        self.assertEqual(event["url"], "https://shop.example")
        self.assertNotIn("secret", event["url"])

    def test_health_and_auth_check(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)
        self.assertEqual(self.client.get("/api/auth/check").status_code, 401)
        response = self.client.get("/api/auth/check", headers=self.auth)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["authenticated"])

    def test_popup_ad_event_categories_and_mode(self):
        for category in ("popup_detected", "popup_allowed", "ad_detected", "tracker_detected"):
            response = self.client.post("/api/events", headers=self.auth, json={
                "category": category, "url": "https://example.org/test", "reason": "Test event", "action": "Detected"
            })
            self.assertEqual(response.status_code, 201)
        mode = self.client.post("/api/settings/protection-mode", headers=self.auth, json={"mode":"strict"})
        self.assertEqual(mode.status_code, 200)
        self.assertEqual(mode.json()["mode"], "strict")

    def test_private_urls_are_rejected(self):
        for url in ("http://127.0.0.1/admin", "http://10.0.0.2/login", "http://169.254.169.254/latest"):
            response = self.client.post("/api/scan/url", json={"url": url, "external_consent": True})
            self.assertEqual(response.status_code, 422)

    def test_scan_history_search_filter_delete_and_clear(self):
        scan = self.client.post("/api/scan/url", json={"url":"https://example.org","external_consent":False})
        self.assertEqual(scan.status_code, 200)
        listed = self.client.get("/api/scans", headers=self.auth)
        self.assertEqual(listed.status_code, 200)
        entries = listed.json()["entries"]
        self.assertEqual(len(entries), 1)
        searched = self.client.get("/api/scans?q=example", headers=self.auth)
        self.assertEqual(searched.status_code, 200)
        filtered = self.client.get("/api/scans?verdict=NO_KNOWN_THREAT_FOUND", headers=self.auth)
        self.assertIn("entries", filtered.json())
        row_id = entries[0]["id"]
        deleted = self.client.delete(f"/api/scans/{row_id}", headers=self.auth)
        self.assertTrue(deleted.json()["deleted"])

    def test_allowlist_add_delete_persistence(self):
        added = self.client.post("/api/whitelist", headers=self.auth, json={"host": "example.org"})
        self.assertEqual(added.status_code, 201)
        row_id = added.json()["id"]
        entries = self.client.get("/api/whitelist", headers=self.auth).json()["entries"]
        self.assertIn("example.org", [entry["host"] for entry in entries])
        removed = self.client.delete(f"/api/whitelist/{row_id}", headers=self.auth)
        self.assertEqual(removed.json()["deleted"], True)

    def test_scan_and_allowlist(self):
        scan = self.client.post("/api/scan/url", json={"url": "http://paypa1.com/verify/account"})
        self.assertEqual(scan.status_code, 200)
        self.assertGreaterEqual(scan.json()["risk_score"], 30)
        added = self.client.post("/api/whitelist", headers=self.auth, json={"host": "example.org"})
        self.assertEqual(added.status_code, 201)
        self.assertEqual(self.client.post("/api/scan/url", json={"url": "https://example.org/login"}).json()["category"], "whitelisted")


if __name__ == "__main__":
    unittest.main()