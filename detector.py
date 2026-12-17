"""Simple, explainable URL indicator checks.

This is an educational rule-based checker, not a reputation service or a
machine-learning classifier. A low score does not prove that a site is safe.
"""

import ipaddress
import re
from urllib.parse import urlparse


SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account", "banking",
    "signin", "password", "wallet", "confirm", "payment",
}
SHORTENING_SERVICES = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "buff.ly", "ow.ly", "cutt.ly",
}


def _normalise_url(raw_url):
    value = raw_url.strip()
    if not value:
        raise ValueError("Enter a URL.")

    # Add a scheme only to make common user input such as example.com parseable.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value

    parsed = urlparse(value)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// website URLs are supported.")
    if not parsed.hostname:
        raise ValueError("That does not look like a valid website URL.")
    if any(char.isspace() for char in value):
        raise ValueError("A URL cannot contain spaces.")
    return value, parsed


def analyze_url(raw_url):
    try:
        url, parsed = _normalise_url(raw_url)
    except ValueError as exc:
        return {
            "error": str(exc),
            "url": raw_url,
            "verdict": None,
            "risk_score": 0,
            "level": None,
            "checks": [],
        }

    host = (parsed.hostname or "").lower().rstrip(".")
    full_lower = url.lower()
    checks = []
    score = 0

    def add_check(label, detail, points=0):
        nonlocal score
        score += points
        checks.append({
            "label": label,
            "detail": detail,
            "flagged": points > 0,
            "points": points,
        })

    try:
        ipaddress.ip_address(host)
        add_check("IP address used as host", "The address uses a numeric IP instead of a domain name.", 25)
    except ValueError:
        add_check("Host format", "The host is a domain name, not a plain IP address.", 0)

    if parsed.scheme.lower() != "https":
        add_check("HTTPS not used", "The URL uses HTTP. HTTPS encrypts traffic but does not by itself prove a site is trustworthy.", 10)
    else:
        add_check("HTTPS present", "The URL uses HTTPS. This is a positive transport-security sign, not a guarantee of legitimacy.", 0)

    if "@" in parsed.netloc:
        add_check("At symbol in address", "An @ symbol in the address can hide the destination host from users.", 20)
    else:
        add_check("No @ symbol", "No @ symbol was found in the network location.", 0)

    if host.startswith("xn--") or ".xn--" in host:
        add_check("Internationalised domain encoding", "The domain contains punycode, which can sometimes be used in look-alike domains.", 15)
    else:
        add_check("No punycode marker", "No punycode marker was found in the domain.", 0)

    labels = host.split(".")
    if len(labels) >= 5:
        add_check("Many subdomains", f"The host contains {len(labels)} domain labels.", 10)
    else:
        add_check("Subdomain count", f"The host contains {len(labels)} domain labels.", 0)

    if len(url) > 100:
        add_check("Long URL", f"The URL is {len(url)} characters long.", 10)
    else:
        add_check("URL length", f"The URL is {len(url)} characters long.", 0)

    if host in SHORTENING_SERVICES:
        add_check("URL shortener", "The host belongs to a known URL-shortening service, which hides the final destination.", 15)
    else:
        add_check("URL shortener check", "The host is not in this project's small URL-shortener list.", 0)

    found_words = sorted(word for word in SUSPICIOUS_WORDS if word in full_lower)
    if found_words:
        add_check("Sensitive or urgency-related words", "Found: " + ", ".join(found_words) + ".", 10)
    else:
        add_check("Keyword check", "No configured sensitive or urgency-related words were found.", 0)

    if host.count("-") >= 2:
        add_check("Multiple hyphens in host", "The domain contains multiple hyphens; inspect it carefully.", 10)
    else:
        add_check("Hyphen check", "The domain does not contain multiple hyphens.", 0)

    if parsed.port and parsed.port not in {80, 443}:
        add_check("Unusual port", f"The URL specifies port {parsed.port}.", 10)
    else:
        add_check("Port check", "No unusual port was detected.", 0)

    score = min(score, 100)
    if score >= 40:
        verdict, level = "Potentially suspicious", "high"
    elif score >= 20:
        verdict, level = "Use caution", "medium"
    else:
        verdict, level = "No major indicators detected", "low"

    return {
        "error": None,
        "url": url,
        "verdict": verdict,
        "risk_score": score,
        "level": level,
        "checks": checks,
    }
