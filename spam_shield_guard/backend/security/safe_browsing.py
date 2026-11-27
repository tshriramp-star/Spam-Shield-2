from __future__ import annotations

import threading
import time
from typing import Any

import httpx


LOOKUP_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
SUPPORTED_THREAT_TYPES = (
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
)


class SafeBrowsingProvider:
    def __init__(self, api_key: str = "", transport: Any = None):
        self.api_key = api_key.strip()
        self.transport = transport
        self._cache: dict[str, tuple[float, dict]] = {}
        self._lock = threading.RLock()
        self._stats = {
            "reputation_checks": 0,
            "malicious_matches": 0,
            "unknown_results": 0,
            "cache_hits": 0,
        }
        self.last_successful_check: str | None = None
        self.last_error: str | None = None

    def clear_cache(self) -> int:
        with self._lock:
            removed = len(self._cache)
            self._cache.clear()
            return removed

    def status(self) -> dict:
        with self._lock:
            if not self.api_key:
                state = "DISCONNECTED"
            elif self.last_error:
                state = "ERROR"
            elif self.last_successful_check:
                state = "CONNECTED"
            else:
                state = "DISCONNECTED"
            return {
                "provider": "Google Safe Browsing",
                "status": state,
                "configured": bool(self.api_key),
                "last_successful_check": self.last_successful_check,
                "last_error": self.last_error,
                "reputation_checks": self._stats["reputation_checks"],
                "malicious_matches": self._stats["malicious_matches"],
                "unknown_results": self._stats["unknown_results"],
                "cache_hits": self._stats["cache_hits"],
            }

    def check_health(self) -> dict:
        return self.lookup("https://example.com/", local_suspicious=False)

    def lookup(self, url: str, local_suspicious: bool = False) -> dict:
        if not self.api_key:
            with self._lock:
                self.last_error = "GOOGLE_SAFE_BROWSING_API_KEY is missing"
                self._stats["unknown_results"] += 1
            return self._unknown("Missing Google Safe Browsing API key")

        cache_key = url
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached:
                expires_at, result = cached
                if expires_at > now:
                    self._stats["cache_hits"] += 1
                    cached_result = dict(result)
                    cached_result["cache_status"] = "hit"
                    return cached_result
                del self._cache[cache_key]

        payload = {
            "client": {"clientId": "spam-shield-guard", "clientVersion": "2.0.0"},
            "threatInfo": {
                "threatTypes": list(SUPPORTED_THREAT_TYPES),
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }

        with self._lock:
            self._stats["reputation_checks"] += 1
        try:
            client = self.transport or httpx.Client(timeout=httpx.Timeout(5.0, connect=3.0))
            response = client.post(
                LOOKUP_ENDPOINT,
                params={"key": self.api_key},
                json=payload,
            )
        except httpx.TimeoutException:
            result = self._unknown("Google Safe Browsing lookup timed out")
        except httpx.NetworkError:
            result = self._unknown("Google Safe Browsing network lookup failed")
        except Exception:
            result = self._unknown("Google Safe Browsing request failed")
        else:
            if response.status_code == 200:
                try:
                    body = response.json()
                except (ValueError, TypeError):
                    result = self._unknown("Google Safe Browsing returned invalid JSON")
                else:
                    if not isinstance(body, dict):
                        result = self._unknown("Google Safe Browsing returned an invalid response")
                    else:
                        matches = body.get("matches")
                        if matches is None:
                            matches = []
                        if not isinstance(matches, list):
                            result = self._unknown("Google Safe Browsing returned invalid threat matches")
                        else:
                            categories = sorted({match.get("threatType") for match in matches if isinstance(match, dict) and match.get("threatType")})
                            if categories:
                                result = {
                                    "status": "MALICIOUS",
                                    "provider_status": "connected",
                                    "threat_categories": categories,
                                    "reason": "Google Safe Browsing reported a threat match.",
                                    "http_status": 200,
                                    "cache_status": "miss",
                                }
                            else:
                                result = {
                                    "status": "NO_MATCH",
                                    "provider_status": "connected",
                                    "threat_categories": [],
                                    "reason": "Google Safe Browsing returned no threat matches.",
                                    "http_status": 200,
                                    "cache_status": "miss",
                                }
                            with self._lock:
                                self.last_successful_check = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                                self.last_error = None
                                ttl = 300 if categories or local_suspicious else 3600
                                self._cache[cache_key] = (time.monotonic() + ttl, dict(result))
                                if categories:
                                    self._stats["malicious_matches"] += 1
            elif response.status_code == 400:
                result = self._unknown("Google Safe Browsing rejected the lookup request")
            elif response.status_code in {401, 403}:
                result = self._unknown("Google Safe Browsing authentication or authorization failed")
            elif response.status_code == 429:
                result = self._unknown("Google Safe Browsing rate limit was reached")
            elif response.status_code >= 500:
                result = self._unknown("Google Safe Browsing service is temporarily unavailable")
            else:
                result = self._unknown(f"Google Safe Browsing returned HTTP {response.status_code}")

        if not isinstance(result, dict):
            result = self._unknown("Google Safe Browsing returned an unexpected result")
        return result

    def _unknown(self, message: str) -> dict:
        with self._lock:
            self.last_error = message
            self._stats["unknown_results"] += 1
        return {
            "status": "UNKNOWN",
            "provider_status": "error",
            "threat_categories": [],
            "reason": message,
            "http_status": None,
            "cache_status": "none",
        }
