"""
Feature Extraction Module for Phishing URL Detection
=====================================================
Extracts numerical features from URLs for ML classification.
"""

import re
import urllib.parse
from typing import List, Dict


# Suspicious keywords commonly found in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "paypal", "ebay", "amazon", "apple", "microsoft",
    "google", "netflix", "password", "confirm", "suspend",
    "limited", "urgent", "click", "free", "winner", "prize"
]

FEATURE_NAMES = [
    "url_length",
    "num_dots",
    "has_at_symbol",
    "has_hyphen_in_domain",
    "uses_https",
    "subdomain_count",
    "has_suspicious_keyword",
    "has_ip_address",
    "domain_length",
    "path_length",
    "num_query_params",
    "num_slashes",
    "has_double_slash",
    "num_special_chars",
    "has_port",
]


def extract_features(url: str) -> List[float]:
    """
    Extract numerical features from a given URL.
    Returns a list of feature values for ML model input.
    """
    try:
        # Ensure URL has a scheme for proper parsing
        if not url.startswith(("http://", "https://")):
            url_to_parse = "http://" + url
        else:
            url_to_parse = url

        parsed = urllib.parse.urlparse(url_to_parse)
        hostname = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""

        features = [
            # 1. URL total length
            len(url),

            # 2. Number of dots in URL
            url.count("."),

            # 3. '@' symbol presence (phishing trick to mislead browser)
            1 if "@" in url else 0,

            # 4. Hyphen in domain name
            1 if "-" in hostname else 0,

            # 5. HTTPS usage
            1 if parsed.scheme == "https" else 0,

            # 6. Subdomain count (dots in hostname minus 1)
            max(0, hostname.count(".") - 1),

            # 7. Suspicious keyword presence
            1 if any(kw in url.lower() for kw in SUSPICIOUS_KEYWORDS) else 0,

            # 8. IP address in URL instead of domain name
            1 if _is_ip_address(hostname) else 0,

            # 9. Domain/hostname length
            len(hostname),

            # 10. Path length
            len(path),

            # 11. Number of query parameters
            len(urllib.parse.parse_qs(query)),

            # 12. Number of slashes in URL
            url.count("/"),

            # 13. Double slash after protocol (redirection indicator)
            1 if "//" in path else 0,

            # 14. Count of special characters (%, =, &, ?)
            sum(url.count(c) for c in ["%", "=", "&", "?", "#"]),

            # 15. Non-standard port usage
            1 if parsed.port and parsed.port not in (80, 443) else 0,
        ]

        return features

    except Exception as e:
        # Return zeros on parse error (safe default)
        print(f"Feature extraction error for URL '{url}': {e}")
        return [0.0] * len(FEATURE_NAMES)


def get_human_readable_indicators(url: str) -> List[str]:
    """
    Returns a list of human-readable phishing indicator strings
    for Explainable AI display on the frontend.
    """
    indicators = []

    try:
        if not url.startswith(("http://", "https://")):
            url_to_parse = "http://" + url
        else:
            url_to_parse = url

        parsed = urllib.parse.urlparse(url_to_parse)
        hostname = parsed.hostname or ""

        if len(url) > 75:
            indicators.append(f"URL is unusually long ({len(url)} characters)")

        if url.count(".") > 4:
            indicators.append(f"Excessive dots in URL ({url.count('.')} dots detected)")

        if "@" in url:
            indicators.append("Contains '@' symbol — used to disguise the real destination")

        if "-" in hostname:
            indicators.append(f"Hyphen found in domain name '{hostname}'")

        if parsed.scheme != "https":
            indicators.append("Not using HTTPS — connection is not encrypted")

        subdomain_count = max(0, hostname.count(".") - 1)
        if subdomain_count >= 2:
            indicators.append(f"Multiple subdomains detected ({subdomain_count})")

        matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url.lower()]
        if matched_keywords:
            indicators.append(f"Suspicious keywords found: {', '.join(matched_keywords[:3])}")

        if _is_ip_address(hostname):
            indicators.append(f"IP address used as domain: {hostname}")

        if "//" in parsed.path:
            indicators.append("Double slash in URL path — possible redirection trick")

        if parsed.port and parsed.port not in (80, 443):
            indicators.append(f"Unusual port number: {parsed.port}")

        special_count = sum(url.count(c) for c in ["%", "=", "&", "?", "#"])
        if special_count > 10:
            indicators.append(f"High number of special characters ({special_count})")

    except Exception as e:
        print(f"Indicator extraction error: {e}")

    return indicators


def get_feature_dict(url: str) -> Dict:
    """Returns features as a labeled dictionary for API responses."""
    values = extract_features(url)
    return dict(zip(FEATURE_NAMES, values))


def _is_ip_address(hostname: str) -> bool:
    """Check if hostname is an IPv4 address."""
    pattern = r"^\d{1,3}(\.\d{1,3}){3}$"
    if re.match(pattern, hostname):
        parts = hostname.split(".")
        return all(0 <= int(p) <= 255 for p in parts)
    return False


if __name__ == "__main__":
    # Quick test
    test_urls = [
        "https://www.google.com",
        "http://secure-login-paypal-update.com/verify?user=abc@paypal.com",
        "http://192.168.1.1/login/update",
    ]
    for url in test_urls:
        print(f"\nURL: {url}")
        print(f"Features: {extract_features(url)}")
        print(f"Indicators: {get_human_readable_indicators(url)}")
