import os
import tempfile
import unittest

from fastapi.testclient import TestClient


class CloudAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        os.environ["SPAM_SHIELD_ENV"] = "test"
        os.environ["SPAM_SHIELD_SESSION_SECRET"] = "test-secret-that-is-at-least-32-characters-long"
        os.environ["SPAM_SHIELD_DATABASE_URL"] = f"sqlite:///{cls.temp.name}/cloud.db"
        os.environ["SPAM_SHIELD_CORS_ORIGINS"] = "http://127.0.0.1:3000"
        from cloud.database import engine
        from cloud.models import Base
        Base.metadata.create_all(bind=engine)
        from cloud.app import app
        cls.app = app

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.client = TestClient(self.app)

    def tearDown(self):
        self.client.close()

    def test_registration_login_logout_and_data_isolation(self):
        first = self.client.post("/api/cloud/register", json={"email":"one@example.org","password":"StrongPassword123!"})
        second = self.client.post("/api/cloud/register", json={"email":"two@example.org","password":"StrongPassword123!"})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)

        login = self.client.post("/api/cloud/login", json={"email":"one@example.org","password":"StrongPassword123!"})
        self.assertEqual(login.status_code, 200)
        csrf = login.json()["csrf_token"]
        me = self.client.get("/api/cloud/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["email"], "one@example.org")

        add = self.client.post("/api/cloud/allowlist", json={"host":"example.org"}, headers={"X-CSRF-Token":csrf})
        self.assertEqual(add.status_code, 200)
        entries = self.client.get("/api/cloud/allowlist")
        self.assertEqual([entry["host"] for entry in entries.json()["entries"]], ["example.org"])

        logout = self.client.post("/api/cloud/logout", headers={"X-CSRF-Token":csrf})
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(self.client.get("/api/cloud/me").status_code, 401)

    def test_password_change_and_account_deletion(self):
        self.client.post("/api/cloud/register", json={"email":"change@example.org","password":"StrongPassword123!"})
        login = self.client.post("/api/cloud/login", json={"email":"change@example.org","password":"StrongPassword123!"})
        self.assertEqual(login.status_code, 200)
        csrf = login.json()["csrf_token"]
        changed = self.client.post("/api/cloud/account/password", json={
            "current_password":"StrongPassword123!", "new_password":"AnotherStrong123!"
        }, headers={"X-CSRF-Token":csrf})
        self.assertEqual(changed.status_code, 200)
        deleted = self.client.delete("/api/cloud/account", headers={"X-CSRF-Token":csrf})
        self.assertEqual(deleted.status_code, 200)
        self.assertTrue(deleted.json()["deleted"])

    def test_invalid_login_and_duplicate_registration(self):
        self.client.post("/api/cloud/register", json={"email":"bad@example.org","password":"StrongPassword123!"})
        invalid = self.client.post("/api/cloud/login", json={"email":"bad@example.org","password":"WrongPassword123!"})
        self.assertEqual(invalid.status_code, 401)
        duplicate = self.client.post("/api/cloud/register", json={"email":"bad@example.org","password":"StrongPassword123!"})
        self.assertEqual(duplicate.status_code, 409)


if __name__ == "__main__":
    unittest.main()
