"""
SafeURL - Feature Extractor
Extracts lexical and structural features from URLs for phishing detection.
All operations are offline (no network calls) to ensure safety and speed.
"""

from collections import Counter
import ipaddress
import math
from pathlib import Path
import re
from typing import Any, Dict, List
from urllib.parse import unquote, urlsplit

# Top abused / suspicious TLDs frequently seen in phishing campaigns
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz", "club", "work",
    "fit", "surf", "icu", "sbs", "cam", "rest", "monster", "click", "link",
    "quest", "live", "online", "site", "website", "space", "support"
}

# Known URL shorteners often used to mask malicious destinations
SHORTENING_SERVICES = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bitly.com", "cutt.ly", "rb.gy", "tiny.cc", "shorturl.at",
    "bl.ink", "lnkd.in", "rebrand.ly", "soo.gd", "s.id"
}

# High-frequency keywords in phishing and credential harvesting attacks
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account", "bank",
    "password", "signin", "confirm", "wallet", "payment", "auth",
    "billing", "support", "recovery", "credential", "portal", "security",
    "webscr", "ebayisapi", "banking", "authenticate", "validation", "service"
]

FEATURE_NAMES = [
    "url_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "question_count",
    "equal_count",
    "slash_count",
    "digit_count",
    "letter_count",
    "digit_ratio",
    "special_char_count",
    "special_char_ratio",
    "hostname_length",
    "domain_length",
    "subdomain_length",
    "subdomain_count",
    "path_length",
    "query_length",
    "is_https",
    "has_ip",
    "has_port",
    "is_shortened",
    "suspicious_tld",
    "suspicious_keyword_count",
    "has_suspicious_pattern",
    "has_punycode",
    "has_encoded_chars",
    "shannon_entropy",
    "hostname_hyphen_count",
    "has_sensitive_keyword_in_host"
]


def calculate_shannon_entropy(text: str) -> float:
    """Calculates the Shannon character entropy of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_feature_dict(url: Any) -> Dict[str, Any]:
    """
    Extracts a dictionary of named features from a URL.
    Safely handles empty values, malformed inputs, IP addresses, and Unicode domains.
    """
    raw_url = str(url or "").strip()
    if not raw_url:
        return {name: 0.0 for name in FEATURE_NAMES}

    # Normalize protocol for parsing
    has_scheme = "://" in raw_url
    url_to_parse = raw_url if has_scheme else "//" + raw_url

    try:
        parsed = urlsplit(url_to_parse)
    except Exception:
        # Fallback sanitize in case of malformed characters
        cleaned = re.sub(r"[^a-zA-Z0-9.:/?#=&_%~-]", "", raw_url)
        parsed = urlsplit("//" + cleaned)

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    # Check for IP address in hostname
    has_ip = 0
    if hostname:
        try:
            ipaddress.ip_address(hostname)
            has_ip = 1
        except ValueError:
            has_ip = 0

    # Non-standard port detection (ports other than 80 and 443)
    has_port = 0
    try:
        if parsed.port is not None and parsed.port not in (80, 443):
            has_port = 1
    except (ValueError, TypeError):
        has_port = 1

    # Hostname decomposition
    # Handle possible trailing dot
    clean_host = hostname.rstrip(".")
    host_parts = clean_host.split(".") if clean_host else []

    if len(host_parts) > 1:
        tld = host_parts[-1]
        domain_part = host_parts[-2]
        subdomain_part = ".".join(host_parts[:-2])
        subdomain_count = max(0, len(host_parts) - 2)
    elif len(host_parts) == 1:
        tld = ""
        domain_part = host_parts[0]
        subdomain_part = ""
        subdomain_count = 0
    else:
        tld = ""
        domain_part = ""
        subdomain_part = ""
        subdomain_count = 0

    # Check for URL shortening service
    is_shortened = 1 if (clean_host in SHORTENING_SERVICES or any(clean_host.endswith("." + s) for s in SHORTENING_SERVICES)) else 0

    # Check for suspicious TLD
    suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0

    # IDN Punycode detection (e.g., xn--...)
    has_punycode = 1 if "xn--" in clean_host else 0

    # Percent encoding check (%20, %3F, etc.)
    has_encoded_chars = 1 if bool(re.search(r"%[0-9a-fA-F]{2}", raw_url)) else 0

    # Suspicious pattern: repeated slashes in path or @ delimiter spoofing
    has_suspicious_pattern = 1 if (bool(re.search(r"//.*//", raw_url)) or ("@" in raw_url and has_scheme)) else 0

    # Character counts & ratios
    url_len = len(raw_url)
    digit_cnt = sum(c.isdigit() for c in raw_url)
    letter_cnt = sum(c.isalpha() for c in raw_url)
    special_cnt = sum(c in "!$%*+~;:_&#=" for c in raw_url)
    digit_ratio = round(digit_cnt / url_len, 4) if url_len > 0 else 0.0
    special_ratio = round(special_cnt / url_len, 4) if url_len > 0 else 0.0

    # Keyword searches
    url_lower = raw_url.lower()
    keyword_cnt = sum(w in url_lower for w in SUSPICIOUS_KEYWORDS)
    host_sensitive = 1 if any(w in clean_host for w in ("admin", "client", "server", "account", "secure", "login", "verify")) else 0

    # Entropy
    entropy = round(calculate_shannon_entropy(raw_url), 4)

    return {
        "url_length": float(url_len),
        "dot_count": float(raw_url.count(".")),
        "hyphen_count": float(raw_url.count("-")),
        "at_count": float(raw_url.count("@")),
        "question_count": float(raw_url.count("?")),
        "equal_count": float(raw_url.count("=")),
        "slash_count": float(raw_url.count("/")),
        "digit_count": float(digit_cnt),
        "letter_count": float(letter_cnt),
        "digit_ratio": float(digit_ratio),
        "special_char_count": float(special_cnt),
        "special_char_ratio": float(special_ratio),
        "hostname_length": float(len(clean_host)),
        "domain_length": float(len(domain_part)),
        "subdomain_length": float(len(subdomain_part)),
        "subdomain_count": float(subdomain_count),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "has_ip": float(has_ip),
        "has_port": float(has_port),
        "is_shortened": float(is_shortened),
        "suspicious_tld": float(suspicious_tld),
        "suspicious_keyword_count": float(keyword_cnt),
        "has_suspicious_pattern": float(has_suspicious_pattern),
        "has_punycode": float(has_punycode),
        "has_encoded_chars": float(has_encoded_chars),
        "shannon_entropy": float(entropy),
        "hostname_hyphen_count": float(clean_host.count("-")),
        "has_sensitive_keyword_in_host": float(host_sensitive)
    }


def extract_feature_vector(url: Any) -> List[float]:
    """
    Extracts an ordered list of numerical feature values matching FEATURE_NAMES.
    Guarantees deterministic feature ordering for model training and prediction.
    """
    feat_dict = extract_feature_dict(url)
    return [feat_dict[name] for name in FEATURE_NAMES]
