
from urllib.parse import urlparse
import re


def analyze_url(url):

    result = {
        "url": url,
        "risk_score": 0,
        "risk_level": "Low",
        "indicators": []
    }

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    # Check 1: URL uses an IP address instead of a domain
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        result["risk_score"] += 25
        result["indicators"].append(
            "URL uses an IP address as its host"
        )

    # Check 2: URL contains an unusual long address
    if len(url) > 100:
        result["risk_score"] += 15
        result["indicators"].append(
            "Unusually long URL"
        )

    # Check 3: URL contains a URL shortener
    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "shorturl.at"
    ]

    if hostname.lower() in shorteners:
        result["risk_score"] += 20
        result["indicators"].append(
            "URL uses a shortening service"
        )

    # Check 4: URL contains suspicious words
    suspicious_words = [
        "login",
        "verify",
        "password",
        "account",
        "bank",
        "urgent"
    ]

    if any(word in url.lower() for word in suspicious_words):
        result["risk_score"] += 15
        result["indicators"].append(
            "URL contains potentially suspicious keywords"
        )

    # Determine risk level
    if result["risk_score"] >= 40:
        result["risk_level"] = "High"

    elif result["risk_score"] >= 20:
        result["risk_level"] = "Medium"

    return result
