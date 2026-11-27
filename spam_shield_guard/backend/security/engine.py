"""Transparent, local URL heuristics. This is triage, not a safety verdict."""

from __future__ import annotations

import ipaddress
import re
import socket
import time
from urllib.parse import quote, unquote
from urllib.parse import urlsplit


SUSPICIOUS_WORDS = (
    "verify", "login", "signin", "account", "password", "wallet",
    "payment", "gift", "prize", "urgent", "suspended", "support",
)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly"}
CONFUSABLES = {
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i",
}
SUSPICIOUS_TLD = {"zip", "mov", "top", "click", "country", "kim", "review", "work", "link"}

BRAND_DOMAINS = {
    "paypal": "paypal.com", "google": "google.com", "microsoft": "microsoft.com",
    "apple": "apple.com", "amazon": "amazon.com", "facebook": "facebook.com",
}


def _edit_distance(left: str, right: str) -> int:
    if len(left) > len(right):
        left, right = right, left
    previous = list(range(len(left) + 1))
    for row, right_char in enumerate(right, 1):
        current = [row]
        for column, left_char in enumerate(left, 1):
            current.append(min(current[-1] + 1, previous[column] + 1,
                               previous[column - 1] + (left_char != right_char)))
        previous = current
    return previous[-1]


def normalize_url(value: str) -> str:
    parsed = urlsplit(value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only valid HTTP(S) URLs can be scanned")
    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    port = parsed.port
    netloc = host if port is None or (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443) else f"{host}:{port}"
    path = quote(unquote(parsed.path), safe="/%:@-._~")
    normalized = f"{parsed.scheme}://{netloc}{path or '/'}"
    if parsed.query:
        normalized += "?" + quote(unquote(parsed.query), safe="=&,%:@/._~-+")
    return normalized[:2048]


def analyze_url(value: str, whitelisted: bool = False) -> dict:
    """Return a reasoned risk score; absence of indicators never means safe."""
    try:
        parsed = urlsplit(value.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return _result("suspicious_url", 100, ["Only valid HTTP(S) URLs can be scanned."], "Do not open")
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (ValueError, UnicodeError, AttributeError):
        return _result("suspicious_url", 100, ["The URL could not be parsed safely."], "Do not open")

    if whitelisted:
        return _result("whitelisted", 0, ["This host is on your local allowlist; heuristic checks were skipped."], "Allow")

    reasons: list[str] = []
    score = 0
    try:
        normalized_url = normalize_url(value)
    except (ValueError, UnicodeError):
        return _result("suspicious_url", 100, ["URL normalization failed safely."], "Do not open")
    if len(normalized_url) > 204:
        reasons.append("URL is unusually long.")
        score += 8
    if len(parsed.path) > 150:
        reasons.append("URL path is unusually long.")
        score += 5
    if re.search(r"%(?:25)*[0-9a-fA-F]{2}|(?:%25){2,}", parsed.path + parsed.query):
        reasons.append("URL contains repeated or double percent encoding.")
        score += 12
    suspicious_params = {"redirect", "url", "next", "continue", "return", "dest", "destination", "checkout", "verify", "login"}
    query_names = {part.split("=", 1)[0].lower() for part in parsed.query.split("&") if "=" in part}
    matched_params = sorted(query_names & suspicious_params)
    if len(matched_params) >= 2:
        reasons.append("Query contains multiple redirect or authentication parameters: " + ", ".join(matched_params[:5]) + ".")
        score += 10
    elif len(parsed.query) > 160:
        reasons.append("Query string is unusually large.")
        score += 6
    if parsed.scheme != "https":
        reasons.append("Connection does not use HTTPS.")
        score += 12
    try:
        ipaddress.ip_address(host)
        reasons.append("The hostname is a raw IP address rather than a named domain.")
        score += 25
    except ValueError:
        pass
    if host in SHORTENERS:
        reasons.append("URL uses a link-shortening service, hiding its final destination.")
        score += 18
    if "@" in parsed.netloc:
        reasons.append("URL contains user-info syntax that can disguise its real host.")
        score += 25
    labels = host.split(".")
    confusable_text = "".join(CONFUSABLES.get(char, char) for char in host)
    if confusable_text != host:
        reasons.append("Hostname contains digits or characters that resemble Latin brand-name letters.")
        score += 18
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("Hostname contains an internationalized/punycode label.")
        score += 20
    if labels[-1].lower() in SUSPICIOUS_TLD:
        reasons.append("Domain uses a high-abuse or commonly abused top-level domain.")
        score += 12
    try:
        port = parsed.port
    except ValueError:
        return _result("suspicious_url", 100, ["URL contains an invalid port value."], "Do not open")
    if port not in (None, 80, 443):
        reasons.append("URL uses a non-standard HTTP(S) port.")
        score += 8
    if len(parsed.fragment) > 0:
        reasons.append("URL contains a fragment that may hide redirect or navigation context.")
        score += 5
    if host.count("-") >= 3 or len(host) > 45:
        reasons.append("Hostname has unusually many hyphens or is unusually long.")
        score += 10
    if len(host.split(".")) >= 5:
        reasons.append("Hostname has an unusually deep subdomain chain.")
        score += 10
    lowered_path = (parsed.path + "?" + parsed.query).lower()
    matched = sorted({word for word in SUSPICIOUS_WORDS if re.search(rf"(?<![a-z]){word}(?![a-z])", lowered_path)})
    if len(matched) >= 2:
        reasons.append("Path/query combines account or urgency terms: " + ", ".join(matched[:4]) + ".")
        score += 15
    labels = host.split(".")
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
    brand = next((name for name, domain in BRAND_DOMAINS.items()
                  if name in labels[:-1] and registrable != domain), None)
    if brand:
        reasons.append(f"Hostname uses the name '{brand}' outside its commonly associated domain.")
        score += 35
    for name, domain in BRAND_DOMAINS.items():
        target = domain.split(".")[0]
        base = labels[-2] if len(labels) >= 2 else labels[0]
        if base != target and _edit_distance(base, target) == 1:
            reasons.append(f"Domain label resembles the known brand '{name}' (lookalike heuristic).")
            score += 30
            break

    score = min(score, 100)
    if not reasons:
        reasons.append("No configured heuristic indicators matched. This is not a safety guarantee; no live reputation source was queried.")
    risk_category = "CRITICAL" if score >= 80 else "HIGH" if score >= 50 else "MODERATE" if score >= 20 else "LOW"
    risk = "high" if score >= 50 else "medium" if score >= 20 else "low"
    action = "Do not open; verify through an independently known source." if risk == "high" else (
        "Check the domain carefully before proceeding." if risk == "medium" else "Proceed only if you expected this destination.")
    return {"category": "suspicious_url" if score >= 20 else "url_review", "risk_score": score,
            "risk_level": risk, "risk_category": risk_category, "reasons": reasons,
            "recommended_action": action, "host": host, "normalized_url": normalized_url,
            "verdict": "indicators_found" if score >= 20 else "no_configured_indicators"}


def validate_scan_url(value: str) -> dict:
    try:
        parsed = urlsplit(value.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Only HTTP and HTTPS URLs are accepted")
        if parsed.username or parsed.password:
            raise ValueError("URLs containing embedded credentials are not accepted")
        port = parsed.port
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except (ValueError, UnicodeDecodeError, AttributeError) as error:
        raise ValueError(str(error)) from None

    try:
        address = ipaddress.ip_address(host)
        addresses = [address]
    except ValueError:
        try:
            records = socket.getaddrinfo(host, port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
            addresses = list({ipaddress.ip_address(record[4][0].split("%", 1)[0]) for record in records})
        except (socket.gaierror, UnicodeError, OSError):
            raise ValueError("The hostname could not be resolved") from None

    if not addresses:
        raise ValueError("The hostname could not be resolved")
    for address in addresses:
        if (address.is_private or address.is_loopback or address.is_link_local or
                address.is_reserved or address.is_multicast or address.is_unspecified):
            raise ValueError("Private, loopback, link-local, and internal addresses are not accepted")
    return {"host": host, "scheme": parsed.scheme}


def scan_hybrid(value: str, provider, whitelisted: bool = False, external_consent: bool = False) -> dict:
    local = analyze_url(value, whitelisted)
    if whitelisted:
        return {
            **local,
            "verdict": "WHITELISTED",
            "threat_source": "Local allowlist",
            "threat_category": None,
            "detection_reason": "This host is on the local allowlist.",
            "scan_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "external_provider_status": "not_requested",
            "cache_status": "none",
            "local_heuristic_result": local,
        }

    external = (provider.lookup(value, local_suspicious=local["risk_level"] in {"medium", "high"})
                if external_consent else {
                    "status": "UNKNOWN", "provider_status": "not_requested",
                    "threat_categories": [],
                    "reason": "External reputation lookup was not requested; no URL was sent to Google.",
                    "http_status": None,
                    "cache_status": "none",
                })
    external_status = external["provider_status"]
    categories = external.get("threat_categories", [])
    if external["status"] == "MALICIOUS":
        verdict = "MALICIOUS"
        local = dict(local)
        local["risk_score"] = max(local.get("risk_score", 0), 80)
        local["risk_level"] = "high"
        local["risk_category"] = "CRITICAL" if local["risk_score"] >= 80 else "HIGH"
        detection_reason = "Google Safe Browsing reported a threat match; local heuristic results are also shown."
        threat_source = "Google Safe Browsing + local heuristics"
    elif local["risk_level"] in {"medium", "high"}:
        verdict = "SUSPICIOUS"
        detection_reason = "Local heuristic indicators matched the URL."
        threat_source = "Local heuristics"
    elif external["status"] == "UNKNOWN":
        verdict = "UNKNOWN"
        detection_reason = "Google Safe Browsing reputation lookup was unavailable."
        threat_source = "External reputation unavailable"
    else:
        verdict = "NO_KNOWN_THREAT_FOUND"
        detection_reason = "Google returned no matches and no local heuristic indicators matched. This is not a guarantee of safety."
        threat_source = "Google Safe Browsing + local heuristics"

    return {
        **local,
        "url": value.strip()[:2048],
        "verdict": verdict,
        "threat_source": threat_source,
        "threat_category": categories[0] if categories else None,
        "detection_reason": detection_reason,
        "scan_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "external_provider_status": external_status,
        "cache_status": external.get("cache_status", "none"),
        "google_safe_browsing": external,
        "local_heuristic_result": local,
    }


def _result(category: str, score: int, reasons: list[str], action: str) -> dict:
    risk_category = "CRITICAL" if score >= 80 else "HIGH" if score >= 50 else "MODERATE" if score >= 20 else "LOW"
    return {"category": category, "risk_score": score, "risk_level": "high" if score >= 50 else "medium" if score >= 20 else "low",
            "risk_category": risk_category, "normalized_url": None,
            "reasons": reasons, "recommended_action": action, "host": None, "verdict": "invalid_input"}