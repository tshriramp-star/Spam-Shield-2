import unittest
from unittest.mock import Mock, patch

import httpx

from backend.security.engine import scan_hybrid
from backend.security.safe_browsing import SafeBrowsingProvider


class FakeResponse:
    def __init__(self, status_code, body=None, json_error=False):
        self.status_code = status_code
        self._body = body
        self._json_error = json_error

    def json(self):
        if self._json_error:
            raise ValueError("invalid json")
        return self._body


class FakeTransport:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error

    def post(self, *args, **kwargs):
        if self.error:
            raise self.error
        return self.response


class SafeBrowsingTests(unittest.TestCase):
    def test_missing_key_is_unknown_without_secret_exposure(self):
        provider = SafeBrowsingProvider("")
        result = provider.lookup("https://example.org")
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(provider.status()["status"], "DISCONNECTED")
        self.assertNotIn("GOOGLE_SAFE_BROWSING_API_KEY", provider.status()["provider"])

    def test_valid_no_match_response(self):
        provider = SafeBrowsingProvider("test-key", FakeTransport(FakeResponse(200, {})))
        result = provider.lookup("https://example.org")
        self.assertEqual(result["status"], "NO_MATCH")
        self.assertEqual(provider.status()["status"], "CONNECTED")

    def test_malicious_match(self):
        response = FakeResponse(200, {"matches": [{"threatType": "MALWARE", "platformType": "ANY_PLATFORM"}]})
        provider = SafeBrowsingProvider("test-key", FakeTransport(response))
        result = provider.lookup("https://malicious.example")
        self.assertEqual(result["status"], "MALICIOUS")
        self.assertIn("MALWARE", result["threat_categories"])
        self.assertEqual(provider.status()["malicious_matches"], 1)

    def test_timeout_unknown(self):
        provider = SafeBrowsingProvider("test-key", FakeTransport(error=httpx.TimeoutException("timeout")))
        result = provider.lookup("https://example.org")
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIn("timed out", result["reason"])

    def test_invalid_key_and_rate_limit(self):
        invalid = SafeBrowsingProvider("test-key", FakeTransport(FakeResponse(403, {})))
        limited = SafeBrowsingProvider("test-key", FakeTransport(FakeResponse(429, {})))
        self.assertIn("authorization", invalid.lookup("https://example.org")["reason"])
        self.assertIn("rate limit", limited.lookup("https://example.org")["reason"])

    def test_invalid_json_unknown(self):
        provider = SafeBrowsingProvider("test-key", FakeTransport(FakeResponse(200, json_error=True)))
        result = provider.lookup("https://example.org")
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIn("invalid JSON", result["reason"])

    def test_cache_hit_and_expiration(self):
        provider = SafeBrowsingProvider("test-key", FakeTransport(FakeResponse(200, {})))
        first = provider.lookup("https://example.org")
        second = provider.lookup("https://example.org")
        self.assertEqual(first["status"], "NO_MATCH")
        self.assertEqual(second["status"], "NO_MATCH")
        self.assertEqual(provider.status()["cache_hits"], 1)
        provider.clear_cache()
        self.assertEqual(provider.status()["reputation_checks"], 1)

    def test_expired_cache_rechecks(self):
        provider = SafeBrowsingProvider("test-key", FakeTransport(FakeResponse(200, {})))
        provider.lookup("https://example.org")
        with patch("backend.security.safe_browsing.time.monotonic", return_value=100000):
            provider.lookup("https://example.org")
        self.assertEqual(provider.status()["reputation_checks"], 2)


class HybridTests(unittest.TestCase):
    def test_local_suspicious_is_not_overridden_by_clean_google(self):
        provider = SafeBrowsingProvider("test-key", FakeTransport(FakeResponse(200, {})))
        result = scan_hybrid("http://paypa1.com/verify/account", provider, external_consent=True)
        self.assertEqual(result["verdict"], "SUSPICIOUS")
        self.assertEqual(result["google_safe_browsing"]["status"], "NO_MATCH")

    def test_google_match_is_malicious(self):
        response = FakeResponse(200, {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})
        provider = SafeBrowsingProvider("test-key", FakeTransport(response))
        result = scan_hybrid("https://example.org", provider, external_consent=True)
        self.assertEqual(result["verdict"], "MALICIOUS")

    def test_clean_google_and_no_local_is_no_known_threat(self):
        provider = SafeBrowsingProvider("test-key", FakeTransport(FakeResponse(200, {})))
        result = scan_hybrid("https://example.org", provider, external_consent=True)
        self.assertEqual(result["verdict"], "NO_KNOWN_THREAT_FOUND")

    def test_provider_failure_is_unknown(self):
        provider = SafeBrowsingProvider("test-key", FakeTransport(error=httpx.TimeoutException("timeout")))
        result = scan_hybrid("https://example.org", provider, external_consent=True)
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_no_external_consent_is_not_requested(self):
        provider = SafeBrowsingProvider("test-key", FakeTransport(FakeResponse(200, {})))
        result = scan_hybrid("https://example.org", provider, external_consent=False)
        self.assertEqual(result["external_provider_status"], "not_requested")
        self.assertEqual(result["verdict"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
