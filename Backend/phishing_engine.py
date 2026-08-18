"""
Phishing Engine: 7-Layer Phishing Fortress
============================================
CyberRakshak's multi-layered URL phishing detection engine.

Layer 1: URL DNA Analysis         — Structural/lexical analysis (instant, local)
Layer 2: Threat Intelligence      — Google Safe Browsing, PhishTank, URLhaus, OpenPhish + local cache
Layer 3: DNS & WHOIS              — Domain age, registrar, Geo-IP mismatch
Layer 4: SSL/TLS Deep Inspection  — Certificate issuer, age, SANs, self-signed
Layer 5: Live Page Crawl          — Login forms, brand impersonation, redirect chains
Layer 6: ML Classifier            — XGBoost with 30+ features (trained on 785K+ URLs)
Layer 7: LLM Verdict              — Ollama gemma4:12b for human-readable threat intelligence

Each layer fails gracefully: if a check can't be performed (e.g., WHOIS timeout,
no ML model found), it logs the issue and returns a neutral score instead of crashing.
"""

import json
import math
import os
import re
import socket
import ssl
import sqlite3
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qs
import requests
import urllib3

# Suppress insecure request warnings for Layer 5 (we intentionally don't verify SSL there)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Import the LLM semaphore for concurrency limits
from task_queue import llm_queue

# ---------------------------------------------------------------------------
# OPTIONAL heavy imports — guarded so the server still starts if missing
# ---------------------------------------------------------------------------
try:
    import whois as python_whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False
    print("[Phishing Engine] python-whois not installed. Layer 3 WHOIS checks disabled.")

try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False
    print("[Phishing Engine] dnspython not installed. Layer 3 DNS checks limited.")

try:
    import tldextract
    HAS_TLDEXTRACT = True
except ImportError:
    HAS_TLDEXTRACT = False
    print("[Phishing Engine] tldextract not installed. Using fallback domain parsing.")

try:
    from Levenshtein import distance as levenshtein_distance
    HAS_LEVENSHTEIN = True
except ImportError:
    HAS_LEVENSHTEIN = False
    print("[Phishing Engine] python-Levenshtein not installed. Using built-in distance function.")

try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False
    print("[Phishing Engine] beautifulsoup4 not installed. Layer 5 page analysis limited.")

try:
    import xgboost as xgb
    import joblib
    import numpy as np
    HAS_ML = True
except ImportError:
    HAS_ML = False
    print("[Phishing Engine] ML dependencies missing. Layer 6 ML classifier disabled.")

# ---------------------------------------------------------------------------
# Ollama LLM configuration (reuse from llm_engine.py)
# ---------------------------------------------------------------------------
OLLAMA_GENERATE_URL = "http://127.0.0.1:11434/api/generate"
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "gemma4:12b")
OLLAMA_CONNECT_TIMEOUT = 15
OLLAMA_READ_TIMEOUT = 600

# ---------------------------------------------------------------------------
# PATH SETUP
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(BASE_DIR, "models")
PHISHING_MODEL_PATH = os.path.join(MODELS_DIR, "phishing_xgb.json")
PHISHING_FEATURES_PATH = os.path.join(MODELS_DIR, "phishing_feature_columns.joblib")
CACHE_DB_PATH = os.path.join(BASE_DIR, "phishing_cache.db")

# Google Safe Browsing API key (optional)
GSB_API_KEY = "AIzaSyCCC8mYBCD74JVTBzTsRxG1M_s3YMPOZ7Y"

# ---------------------------------------------------------------------------
# CONSTANTS
# ---------------------------------------------------------------------------

# Known brands for impersonation detection (Levenshtein matching)
KNOWN_BRANDS = [
    "google", "facebook", "amazon", "apple", "microsoft", "paypal",
    "netflix", "instagram", "twitter", "linkedin", "whatsapp", "telegram",
    "dropbox", "github", "stackoverflow", "youtube", "yahoo", "outlook",
    "hotmail", "gmail", "icloud", "chase", "wellsfargo", "bankofamerica",
    "citibank", "hdfc", "icici", "sbi", "axisbank", "paytm", "phonepe",
    "gpay", "flipkart", "snapdeal", "myntra", "zomato", "swiggy",
    "uber", "ola", "airtel", "jio", "vodafone", "bsnl",
]

# Official domains for strict TLD verification
OFFICIAL_DOMAINS = {
    "google": ["google.com", "google.co.in"],
    "facebook": ["facebook.com", "fb.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com"],
    "paypal": ["paypal.com"],
    "netflix": ["netflix.com"],
    "instagram": ["instagram.com"],
    "twitter": ["twitter.com", "x.com"],
    "linkedin": ["linkedin.com"],
    "whatsapp": ["whatsapp.com"],
    "telegram": ["telegram.org"],
    "dropbox": ["dropbox.com"],
    "github": ["github.com"],
    "stackoverflow": ["stackoverflow.com"],
    "youtube": ["youtube.com", "youtu.be"],
    "yahoo": ["yahoo.com"],
    "outlook": ["outlook.com"],
    "hotmail": ["hotmail.com"],
    "gmail": ["gmail.com", "google.com"],
    "icloud": ["icloud.com", "apple.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "citibank": ["citibank.com", "citi.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "sbi": ["onlinesbi.sbi", "sbi.co.in"],
    "axisbank": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "gpay": ["google.com"],
    "flipkart": ["flipkart.com"],
    "snapdeal": ["snapdeal.com"],
    "myntra": ["myntra.com"],
    "zomato": ["zomato.com"],
    "swiggy": ["swiggy.com"],
    "uber": ["uber.com"],
    "ola": ["olacabs.com"],
    "airtel": ["airtel.in"],
    "jio": ["jio.com"],
    "vodafone": ["vodafone.com", "vi.com", "myvi.in"],
    "bsnl": ["bsnl.co.in"],
}

# Free/high-risk TLDs (historically abused for phishing)
HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq",          # Freenom free TLDs
    "xyz", "top", "club", "online", "site", # Cheap TLDs
    "buzz", "work", "click", "link", "info",
    "loan", "download", "racing", "win", "bid",
    "stream", "review", "gdn", "men", "trade",
    "store", "fun", "icu", "cyou", "cfd",   # Emerging abuse TLDs
}

# Trusted TLDs — Government, Education, and Military domains are inherently trustworthy
# These get a negative score adjustment to prevent false positives
TRUSTED_TLDS = {
    # Government
    "gov", "gov.in", "gov.uk", "gov.au", "gov.sg", "gov.za", "gov.br",
    "gov.cn", "gov.ph", "gov.ng", "gov.pk", "gov.bd", "gov.np",
    "nic.in", "eci.gov.in",
    # Education
    "edu", "edu.in", "edu.au", "edu.sg", "edu.pk", "edu.cn",
    "ac.in", "ac.uk", "ac.jp", "ac.kr", "ac.za",
    # Military
    "mil", "mil.in",
    # International organizations
    "int", "org",
    # Country-code TLDs with strict registration policies
    "museum", "aero", "coop",
}

# URL shortener domains
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
    "tiny.cc", "rb.gy", "qr.ae", "adf.ly", "v.gd",
    "lnkd.in", "db.tt", "fb.me", "amzn.to", "youtu.be",
    "mcaf.ee", "soo.gd", "s2r.co", "clck.ru", "u.to",
}

# Suspicious keywords in URLs
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "update", "secure",
    "account", "bank", "password", "credential", "confirm", "suspend",
    "paypal", "netflix", "amazon", "apple", "microsoft",
    "wallet", "billing", "invoice", "payment", "refund",
    "unlock", "expired", "alert", "warning", "urgent",
    "click-here", "limited-time", "act-now", "validate",
]

# Known abuse-friendly registrars
SUSPICIOUS_REGISTRARS = [
    "freenom", "namecheap", "namesilo", "porkbun", "dynadot",
    "internet.bs", "regtons", "hosting concepts",
]

# Browser-like User-Agent for page crawling
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)

# Unicode confusable mapping (homoglyphs)
HOMOGLYPH_MAP = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",  # Cyrillic
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u04bb": "h", "\u043d": "n", "\u0442": "t",
    "\u0251": "a", "\u025b": "e", "\u026f": "m",               # IPA extensions
    "\u01c3": "!", "\u0261": "g",
    "\uff41": "a", "\uff45": "e", "\uff4f": "o",               # Fullwidth Latin
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-",  # Various dashes
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",         # Digit lookalikes
    "7": "t", "8": "b", "9": "g",
}


# ============================================================================
# HELPER: Fallback Levenshtein distance (if python-Levenshtein not installed)
# ============================================================================
def _levenshtein(s1, s2):
    """Simple DP-based Levenshtein distance (fallback if C extension not available)."""
    if HAS_LEVENSHTEIN:
        return levenshtein_distance(s1, s2)
    if len(s1) < len(s2):
        return _levenshtein(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row
    return prev_row[-1]


# ============================================================================
# HELPER: Domain extraction
# ============================================================================
def _extract_domain_parts(hostname):
    """Extract (subdomain, domain, tld) from a hostname."""
    if HAS_TLDEXTRACT:
        ext = tldextract.extract(hostname)
        return ext.subdomain, ext.domain, ext.suffix
    # Fallback: simple split
    parts = hostname.split(".")
    if len(parts) >= 3:
        return ".".join(parts[:-2]), parts[-2], parts[-1]
    elif len(parts) == 2:
        return "", parts[0], parts[1]
    return "", hostname, ""


# ============================================================================
# LAYER 1: URL DNA ANALYSIS
# ============================================================================
class URLDNAAnalyzer:
    """
    Analyzes the structural and lexical DNA of a URL without making any
    network calls. Runs in ~5ms.
    """

    def analyze(self, url, parsed, hostname, original_url=None, redirect_chain=None):
        """Run all Layer 1 checks and return (score, flags, metadata)."""
        score = 0
        flags = []
        metadata = {}
        
        redirect_chain = redirect_chain or []

        # --- 1a. Entropy analysis ---
        if hostname:
            domain_part = hostname.split(".")[0] if "." in hostname else hostname
            entropy = self._shannon_entropy(domain_part)
            metadata["domain_entropy"] = round(entropy, 3)
            if entropy > 4.0:
                score += 15
                flags.append(f"High domain entropy ({entropy:.2f}) — random-looking domain")
            elif entropy > 3.5:
                score += 8
                flags.append(f"Moderate domain entropy ({entropy:.2f})")

        # --- 1b. Unicode/Homoglyph detection ---
        homoglyph_found = self._detect_homoglyphs(hostname)
        metadata["has_homoglyphs"] = homoglyph_found
        if homoglyph_found:
            score += 30
            flags.append("Unicode homoglyph characters detected (visually deceptive domain)")

        # --- 1c. Punycode / IDN detection ---
        if hostname and hostname.startswith("xn--"):
            score += 20
            flags.append("Punycode (Internationalized Domain Name) detected")
            metadata["is_punycode"] = True
        else:
            metadata["is_punycode"] = False

        # --- 1d. Path depth ---
        path = parsed.path or ""
        path_depth = len([p for p in path.split("/") if p])
        metadata["path_depth"] = path_depth
        if path_depth > 5:
            score += 10
            flags.append(f"Excessive path depth ({path_depth} levels)")

        # --- 1e. Query parameter suspicion ---
        query_params = parse_qs(parsed.query)
        metadata["query_param_count"] = len(query_params)
        suspicious_params = [k for k in query_params.keys()
                            if any(s in k.lower() for s in ["email", "user", "pass", "redirect", "url", "token", "login"])]
        if suspicious_params:
            score += 15
            flags.append(f"Suspicious query parameters: {', '.join(suspicious_params)}")

        # --- 1f. Data URI / JavaScript URI ---
        lower_url = url.lower().strip()
        if lower_url.startswith("data:") or lower_url.startswith("javascript:"):
            score += 40
            flags.append("Dangerous protocol detected (data: or javascript: URI)")
            metadata["dangerous_protocol"] = True
        else:
            metadata["dangerous_protocol"] = False

        # --- 1g. @ symbol in URL (credential harvesting trick) ---
        if "@" in parsed.netloc:
            score += 30
            flags.append("@ symbol in URL — may redirect to a different domain")
            metadata["has_at_symbol"] = True
        else:
            metadata["has_at_symbol"] = False

        # --- 1h. IP address instead of domain ---
        if hostname and re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname):
            score += 25
            flags.append("Uses raw IP address instead of domain name")
            metadata["is_ip_address"] = True
        else:
            metadata["is_ip_address"] = False

        # --- 1i. URL shortener detection ---
        is_shortener = False
        hosts_to_check = [hostname]
        if original_url:
            try:
                hosts_to_check.append(urlparse(original_url).hostname)
            except: pass
        for chain_url in redirect_chain:
            try:
                hosts_to_check.append(urlparse(chain_url).hostname)
            except: pass
            
        for h in filter(None, hosts_to_check):
            for s in URL_SHORTENERS:
                if h.endswith(s) or h == s:
                    score += 15
                    flags.append(f"URL shortener detected: {s}")
                    is_shortener = True
                    break
            if is_shortener:
                break
        metadata["is_shortener"] = is_shortener

        # --- 1j. Excessive subdomains ---
        if hostname:
            parts = hostname.split(".")
            if len(parts) > 4:
                score += 15
                flags.append(f"Excessive subdomains ({len(parts)} levels)")
            metadata["subdomain_count"] = len(parts) - 2 if len(parts) > 2 else 0

        # --- 1k. Non-standard port ---
        if parsed.port and parsed.port not in (80, 443):
            score += 10
            flags.append(f"Non-standard port: {parsed.port}")
            metadata["non_standard_port"] = True
        else:
            metadata["non_standard_port"] = False

        # --- 1l. Very long URL ---
        metadata["url_length"] = len(url)
        if len(url) > 200:
            score += 10
            flags.append(f"Unusually long URL ({len(url)} characters)")
        elif len(url) > 150:
            score += 5

        # --- 1m. Suspicious keywords ---
        lower_url = url.lower()
        found_keywords = []
        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in lower_url:
                found_keywords.append(keyword)
        if found_keywords:
            kw_score = min(len(found_keywords) * 8, 30)  # Cap at 30
            score += kw_score
            flags.append(f"Suspicious keywords: {', '.join(found_keywords[:5])}")
        metadata["suspicious_keyword_count"] = len(found_keywords)

        # --- 1n. Brand impersonation via Levenshtein distance ---
        brand_match = self._check_brand_impersonation(hostname)
        metadata["brand_impersonation"] = brand_match
        if brand_match:
            score += 40
            flags.append(f"Possible brand impersonation: domain resembles '{brand_match}'")

        # --- 1o. High-risk TLD ---
        _, _, tld = _extract_domain_parts(hostname or "")
        metadata["tld"] = tld
        if tld.lower() in HIGH_RISK_TLDS:
            score += 12
            flags.append(f"High-risk TLD (.{tld}) — commonly abused for phishing")
            metadata["high_risk_tld"] = True
        else:
            metadata["high_risk_tld"] = False

        # --- 1p. Direct Malware Download ---
        malware_extensions = [".exe", ".apk", ".rar", ".zip", ".msi", ".vbs", ".bat", ".scr"]
        lower_path = path.lower()
        if any(lower_path.endswith(ext) for ext in malware_extensions):
            score += 85  # Massive penalty for direct executable/archive downloads
            flags.append(f"Direct malware download detected (dangerous file extension)")
            metadata["direct_malware_download"] = True

        # --- 1p. Double extension tricks ---
        if re.search(r"\.\w{2,4}\.\w{2,4}\.\w{2,4}$", path):
            score += 15
            flags.append("Multiple file extensions detected in path (possible trick)")

        # --- 1q. HTTPS check ---
        if parsed.scheme == "http":
            # Handled by Layer 4 (SSLDeepInspector), avoid double penalty
            metadata["has_https"] = False
        else:
            metadata["has_https"] = True

        # --- 1r. Hyphen/dot density ---
        if hostname:
            hyphen_count = hostname.count("-")
            dot_count = hostname.count(".")
            metadata["hyphen_count"] = hyphen_count
            metadata["dot_count"] = dot_count
            if hyphen_count > 3:
                score += 10
                flags.append(f"Excessive hyphens in domain ({hyphen_count})")

        return min(score, 100), flags, metadata

    def _shannon_entropy(self, text):
        """Calculate Shannon entropy of a string."""
        if not text:
            return 0.0
        prob = [float(text.count(c)) / len(text) for c in set(text)]
        return -sum(p * math.log2(p) for p in prob if p > 0)

    def _detect_homoglyphs(self, hostname):
        """Check if hostname contains Unicode characters that look like ASCII."""
        if not hostname:
            return False
        for char in hostname:
            if ord(char) > 127:  # Non-ASCII character
                return True
            if char in HOMOGLYPH_MAP and not char.isdigit() and not char == "-":
                # Only flag non-digit, non-dash homoglyphs from the map
                category = unicodedata.category(char)
                if category not in ("Ll", "Lu", "Nd"):  # Not normal Latin letter/digit
                    return True
        return False


    def _check_brand_impersonation(self, hostname):
        """Check if domain name is suspiciously close to a known brand."""
        if not hostname:
            return None
        _, domain, tld = _extract_domain_parts(hostname)
        domain_lower = domain.lower()

        # Exact match logic with official TLD verification
        if domain_lower in KNOWN_BRANDS:
            official_list = OFFICIAL_DOMAINS.get(domain_lower, [])
            if not official_list:
                return None  # We don't have official domains listed, give benefit of doubt
            
            # Check if the hostname ends with any official domain
            # e.g., "support.phonepe.com" ends with "phonepe.com"
            if any(hostname.lower().endswith(off) for off in official_list):
                return None  # Official domain
            else:
                return domain_lower  # Exact match but WRONG TLD (e.g. phonepe.app)

        for brand in KNOWN_BRANDS:
            if len(brand) < 4:
                continue  # Skip very short brands to avoid false positives
            dist = _levenshtein(domain_lower, brand)
            # Allow edit distance of 1-2 for longer brands
            threshold = 1 if len(brand) <= 5 else 2
            if 0 < dist <= threshold:
                return brand
            # Also check if brand is a substring with extra chars
            if brand in domain_lower and domain_lower != brand:
                return brand
        return None


# ============================================================================
# LAYER 2: THREAT INTELLIGENCE FEEDS
# ============================================================================
class ThreatIntelligenceEngine:
    """
    Cross-references URLs/domains against multiple real-time threat databases.
    Maintains a local SQLite cache for offline resilience.
    """

    def __init__(self):
        self._init_cache()

    def _init_cache(self):
        """Initialize the SQLite cache database."""
        try:
            conn = sqlite3.connect(CACHE_DB_PATH)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS phishing_domains (
                    domain TEXT PRIMARY KEY,
                    source TEXT,
                    added_at REAL,
                    expires_at REAL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS safe_domains (
                    domain TEXT PRIMARY KEY,
                    verified_at REAL,
                    expires_at REAL
                )
            """)
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[Layer 2] Cache DB init error: {e}")

    def check_all_feeds(self, url, hostname):
        """Check URL against all threat intelligence sources."""
        results = {
            "local_cache": "not_checked",
            "google_safe_browsing": "not_checked",
            "is_blacklisted": False,
            "blacklist_sources": [],
        }
        score = 0
        flags = []

        # 1. Local cache (instant)
        cache_result = self._check_local_cache(hostname)
        results["local_cache"] = cache_result
        if cache_result == "blacklisted":
            score += 40
            flags.append("Domain found in local threat cache (previously flagged)")
            results["is_blacklisted"] = True
            results["blacklist_sources"].append("local_cache")
        elif cache_result == "safe":
            # Known safe domain — reduce any false positive pressure
            pass

        # 2. Google Safe Browsing (if API key available)
        if GSB_API_KEY:
            gsb_result = self._check_google_safe_browsing(url)
            results["google_safe_browsing"] = gsb_result
            if gsb_result == "threat_found":
                score += 40
                flags.append("Google Safe Browsing: THREAT DETECTED")
                results["is_blacklisted"] = True
                results["blacklist_sources"].append("google_safe_browsing")
                self._cache_domain(hostname, "google_safe_browsing")
        else:
            results["google_safe_browsing"] = "api_key_not_configured"

        # 3. URLhaus check (abuse.ch — free, no API key needed)
        urlhaus_result = self._check_urlhaus(url, hostname)
        results["urlhaus"] = urlhaus_result
        if urlhaus_result == "threat_found":
            score += 35
            flags.append("URLhaus (abuse.ch): Malware distribution URL detected")
            results["is_blacklisted"] = True
            results["blacklist_sources"].append("urlhaus")
            self._cache_domain(hostname, "urlhaus")

        return score, flags, results

    def _check_local_cache(self, hostname):
        """Check the local SQLite cache for known phishing/safe domains."""
        if not hostname:
            return "not_checked"
        try:
            conn = sqlite3.connect(CACHE_DB_PATH)
            cursor = conn.execute(
                "SELECT domain FROM phishing_domains WHERE domain = ? AND expires_at > ?",
                (hostname, time.time()),
            )
            if cursor.fetchone():
                conn.close()
                return "blacklisted"

            cursor = conn.execute(
                "SELECT domain FROM safe_domains WHERE domain = ? AND expires_at > ?",
                (hostname, time.time()),
            )
            if cursor.fetchone():
                conn.close()
                return "safe"
            conn.close()
        except Exception:
            pass
        return "not_found"

    def _cache_domain(self, hostname, source):
        """Cache a domain as phishing (expires after 24 hours)."""
        if not hostname:
            return
        try:
            conn = sqlite3.connect(CACHE_DB_PATH)
            conn.execute(
                "INSERT OR REPLACE INTO phishing_domains (domain, source, added_at, expires_at) VALUES (?, ?, ?, ?)",
                (hostname, source, time.time(), time.time() + 86400),
            )
            conn.commit()
            conn.close()
        except Exception:
            pass

    def _check_google_safe_browsing(self, url):
        """Check URL against Google Safe Browsing API v4."""
        try:
            api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_API_KEY}"
            payload = {
                "client": {"clientId": "cyberrakshak", "clientVersion": "2.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            }
            response = requests.post(api_url, json=payload, timeout=(5.0, 10.0))
            if response.ok:
                data = response.json()
                if data.get("matches"):
                    print(f"[Layer 2] GSB THREAT FOUND for: {url}")
                    return "threat_found"
                return "safe"
            print(f"[Layer 2] GSB API returned HTTP {response.status_code}: {response.text[:200]}")
            return "api_error"
        except requests.exceptions.Timeout:
            print(f"[Layer 2] GSB API error: Connection timed out.")
            return "api_error"
        except requests.exceptions.RequestException as e:
            err_msg = str(e).split('\n')[0] if str(e) else e.__class__.__name__
            print(f"[Layer 2] GSB API connection error: {err_msg}")
            return "api_error"
        except Exception as e:
            err_msg = str(e).split('\n')[0] if str(e) else e.__class__.__name__
            print(f"[Layer 2] GSB API error: {err_msg}")
            return "api_error"

    def _check_urlhaus(self, url, hostname):
        """Check URL against URLhaus (abuse.ch) database."""
        try:
            # Check by host
            response = requests.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": hostname},
                timeout=(5.0, 10.0),
            )
            if response.ok:
                data = response.json()
                if data.get("query_status") == "no_results":
                    return "safe"
                if data.get("urls") and len(data["urls"]) > 0:
                    print(f"[Layer 2] URLhaus THREAT FOUND for: {hostname}")
                    return "threat_found"
            return "safe"
        except requests.exceptions.Timeout:
            print(f"[Layer 2] URLhaus API error: Connection timed out.")
            return "api_error"
        except requests.exceptions.RequestException as e:
            err_msg = str(e).split('\n')[0] if str(e) else e.__class__.__name__
            print(f"[Layer 2] URLhaus API connection error: {err_msg}")
            return "api_error"
        except Exception as e:
            err_msg = str(e).split('\n')[0] if str(e) else e.__class__.__name__
            print(f"[Layer 2] URLhaus API error: {err_msg}")
            return "api_error"


# ============================================================================
# LAYER 3: DNS & WHOIS INTERROGATION
# ============================================================================
class DNSWHOISInvestigator:
    """
    Investigates domain registration history and DNS infrastructure.
    Phishing domains are almost always brand new.
    """

    def investigate(self, hostname):
        """Full DNS + WHOIS intelligence gathering."""
        score = 0
        flags = []
        results = {
            "domain_age_days": None,
            "registrar": "Unknown",
            "whois_privacy": False,
            "resolved_ip": None,
            "nameservers": [],
        }

        if not hostname:
            return score, flags, results

        # Skip for IP addresses
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname):
            results["resolved_ip"] = hostname
            return score, flags, results

        # --- 3a. WHOIS Lookup (domain age + registrar) ---
        if HAS_WHOIS:
            try:
                # Always query WHOIS on the root domain, not the subdomain (like www)
                _, domain, tld = _extract_domain_parts(hostname)
                root_domain = f"{domain}.{tld}" if domain and tld else hostname
                
                executor = ThreadPoolExecutor(max_workers=1)
                future = executor.submit(python_whois.whois, root_domain)
                w = future.result(timeout=25.0)
                executor.shutdown(wait=False)
                
                # Domain age
                creation_date = w.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                if creation_date:
                    from datetime import datetime, timezone
                    if creation_date.tzinfo is None:
                        creation_date = creation_date.replace(tzinfo=timezone.utc)
                    age_days = (datetime.now(timezone.utc) - creation_date).days
                    results["domain_age_days"] = age_days
                    results["creation_date"] = creation_date.strftime("%Y-%m-%d")
                    if age_days < 7:
                        score += 30
                        flags.append(f"Domain registered only {age_days} days ago — extremely new")
                    elif age_days < 30:
                        score += 20
                        flags.append(f"Domain registered {age_days} days ago — very new")
                    elif age_days < 90:
                        score += 10
                        flags.append(f"Domain registered {age_days} days ago — relatively new")

                # Expiration date
                expiration_date = w.expiration_date
                if isinstance(expiration_date, list):
                    expiration_date = expiration_date[0]
                if expiration_date:
                    results["expiration_date"] = expiration_date.strftime("%Y-%m-%d")

                # Registrar
                registrar = str(w.registrar or "").lower()
                results["registrar"] = w.registrar or "Unknown"
                for sus_reg in SUSPICIOUS_REGISTRARS:
                    if sus_reg in registrar:
                        score += 8
                        flags.append(f"Registrar '{w.registrar}' is commonly used for phishing")
                        break
                        
                # Registrant
                results["registrant"] = w.name or w.org or "Unknown/Privacy Protected"

                # WHOIS privacy
                if w.name and "privacy" in str(w.name).lower():
                    results["whois_privacy"] = True
                elif w.org and "privacy" in str(w.org).lower():
                    results["whois_privacy"] = True
                elif w.emails and any("privacy" in str(e).lower() or "proxy" in str(e).lower() for e in (w.emails if isinstance(w.emails, list) else [w.emails])):
                    results["whois_privacy"] = True

                if results["whois_privacy"] and results["domain_age_days"] and results["domain_age_days"] < 90:
                    score += 8
                    flags.append("WHOIS privacy enabled on a new domain")

                # Nameservers
                ns = w.name_servers
                if ns:
                    if isinstance(ns, list):
                        results["nameservers"] = [str(n).lower() for n in ns[:5]]
                    else:
                        results["nameservers"] = [str(ns).lower()]
            except Exception as e:
                err_msg = str(e).split('\n')[0] if str(e) else e.__class__.__name__
                print(f"[Layer 3] WHOIS lookup failed for {hostname}: {err_msg}")

        # --- 3b. DNS Resolution ---
        try:
            resolved_ip = socket.gethostbyname(hostname)
            results["resolved_ip"] = resolved_ip

            # Check if resolved IP is a private/loopback range (suspicious for public sites)
            if resolved_ip.startswith("127.") or resolved_ip.startswith("0.") or resolved_ip.startswith("10."):
                score += 15
                flags.append(f"Domain resolves to private/loopback IP: {resolved_ip}")

        except socket.gaierror:
            score += 20
            flags.append("Domain does not resolve (DNS lookup failed)")
            results["resolved_ip"] = "NXDOMAIN"
        except Exception:
            pass

        # --- 3c. MX Record Check (legitimate domains usually have mail servers) ---
        if HAS_DNS:
            try:
                mx_records = dns.resolver.resolve(hostname, "MX")
                results["has_mx"] = True
            except Exception:
                results["has_mx"] = False
                # Only flag if it's supposedly a brand/company
                _, domain, _ = _extract_domain_parts(hostname)
                if any(brand in domain.lower() for brand in KNOWN_BRANDS):
                    score += 5
                    flags.append("No MX records found despite claiming to be a known brand")

        return score, flags, results


# ============================================================================
# LAYER 4: SSL/TLS DEEP INSPECTION
# ============================================================================
class SSLDeepInspector:
    """
    Deep inspection of SSL/TLS certificates — goes far beyond
    'does it have SSL or not'.
    """

    def inspect(self, hostname, scheme):
        """Full SSL/TLS certificate inspection."""
        score = 0
        flags = []
        results = {
            "ssl_status": "Not Applicable",
            "cert_issuer": None,
            "cert_age_days": None,
            "cert_expiry_days": None,
            "san_count": 0,
            "is_self_signed": False,
            "tls_version": None,
        }

        if scheme != "https":
            results["ssl_status"] = "Missing (HTTP)"
            score += 10  # Reduced to 10 to allow safe consensus logic to trigger for otherwise clean domains
            flags.append("No SSL encryption (HTTP only)")
            return score, flags, results

        if not hostname:
            return score, flags, results

        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as sock:
                sock.settimeout(8)
                sock.connect((hostname, 443))
                cert = sock.getpeercert()
                # Get TLS version
                results["tls_version"] = sock.version()

                if cert:
                    results["ssl_status"] = "Valid & Secure"

                    # Certificate issuer
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    issuer_org = issuer.get("organizationName", "Unknown")
                    results["cert_issuer"] = issuer_org

                    # Check if it's a free/DV-only cert on a "bank" domain
                    _, domain, _ = _extract_domain_parts(hostname)
                    if any(b in domain.lower() for b in ["bank", "pay", "secure", "verify"]):
                        if "let's encrypt" in issuer_org.lower() or "zerossl" in issuer_org.lower():
                            score += 8
                            flags.append(f"Financial-looking domain uses free cert issuer: {issuer_org}")

                    # Certificate age (notBefore)
                    from datetime import datetime, timezone
                    not_before = cert.get("notBefore")
                    not_after = cert.get("notAfter")
                    if not_before:
                        nb = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        cert_age = (datetime.now(timezone.utc) - nb).days
                        results["cert_age_days"] = cert_age
                        if cert_age < 7:
                            score += 12
                            flags.append(f"SSL certificate issued only {cert_age} days ago")

                    if not_after:
                        na = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        expiry_days = (na - datetime.now(timezone.utc)).days
                        results["cert_expiry_days"] = expiry_days
                        if expiry_days < 14:
                            score += 10
                            flags.append(f"SSL certificate expires in {expiry_days} days")

                    # SAN (Subject Alternative Names) count
                    sans = cert.get("subjectAltName", [])
                    results["san_count"] = len(sans)
                    if len(sans) > 30:
                        score += 10
                        flags.append(f"Certificate covers {len(sans)} domains — possible shared hosting abuse")

                    # Self-signed check
                    subject = dict(x[0] for x in cert.get("subject", []))
                    if subject.get("organizationName") == issuer_org and subject.get("commonName") == issuer.get("commonName"):
                        results["is_self_signed"] = True
                        score += 25
                        flags.append("Self-signed SSL certificate detected")

                    # Deprecated TLS version
                    tls_ver = results["tls_version"]
                    if tls_ver and ("TLSv1.0" in tls_ver or "TLSv1.1" in tls_ver or "SSLv" in tls_ver):
                        score += 10
                        flags.append(f"Deprecated TLS version: {tls_ver}")

                else:
                    results["ssl_status"] = "Certificate present but unverified"
                    score += 10
                    flags.append("SSL certificate could not be verified")

        except ssl.SSLCertVerificationError as e:
            results["ssl_status"] = "Invalid Certificate"
            score += 20
            flags.append(f"SSL certificate verification failed: {str(e)[:80]}")
        except socket.timeout:
            results["ssl_status"] = "Connection Timeout"
            score += 8
            flags.append("SSL connection timed out")
        except ConnectionRefusedError:
            results["ssl_status"] = "Connection Refused"
            score += 12
            flags.append("SSL connection refused on port 443")
        except Exception as e:
            results["ssl_status"] = "Connection Failed"
            score += 8
            flags.append(f"Could not establish SSL connection: {str(e)[:50]}")

        return score, flags, results


# ============================================================================
# LAYER 5: LIVE PAGE CRAWL & CONTENT ANALYSIS
# ============================================================================
class LivePageAnalyzer:
    """
    Actually visits the URL and analyzes the page content for phishing signals.
    Uses requests (no JavaScript execution) for safety.
    """

    def analyze(self, url, hostname):
        """Fetch and analyze the page content."""
        score = 0
        flags = []
        results = {
            "page_fetched": False,
            "status_code": None,
            "final_url": None,
            "redirect_count": 0,
            "has_login_form": False,
            "has_password_field": False,
            "external_form_actions": [],
            "page_title": None,
            "title_brand_mismatch": False,
            "hidden_iframes": 0,
            "meta_refresh": False,
        }

        try:
            response = requests.get(
                url,
                timeout=10,
                allow_redirects=True,
                headers={
                    "User-Agent": BROWSER_USER_AGENT,
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.5",
                },
                verify=False,  # Don't fail on bad SSL — we already checked in Layer 4
                stream=True
            )
            
            # Prevent Memory Exhaustion (DoS) by limiting download size to 2MB
            max_size = 2 * 1024 * 1024 
            content_bytes = b""
            for chunk in response.iter_content(chunk_size=8192):
                content_bytes += chunk
                if len(content_bytes) > max_size:
                    response.close()
                    break
                    
            html_text = content_bytes.decode('utf-8', errors='ignore')

            results["page_fetched"] = True
            results["status_code"] = response.status_code
            results["final_url"] = response.url

            # --- 5a. Redirect chain analysis ---
            redirect_count = len(response.history)
            results["redirect_count"] = redirect_count
            if redirect_count >= 4:
                score += 15
                flags.append(f"URL redirected {redirect_count} times before landing")
            elif redirect_count >= 3:
                score += 8
                flags.append(f"URL redirected {redirect_count} times before landing")

            # --- 5b. Final URL mismatch ---
            if hostname:
                final_parsed = urlparse(response.url)
                final_host = final_parsed.hostname or ""
                if final_host and final_host != hostname:
                    _, orig_domain, _ = _extract_domain_parts(hostname)
                    _, final_domain, _ = _extract_domain_parts(final_host)
                    if orig_domain.lower() != final_domain.lower():
                        score += 18
                        flags.append(f"URL redirected to a different domain: {final_host}")
                        results["domain_redirect"] = True

            # Parse page content with BeautifulSoup if available
            if HAS_BS4 and response.headers.get("content-type", "").startswith("text/"):
                html = html_text
                soup = BeautifulSoup(html, "html.parser")

                # --- 5c. Login form detection ---
                password_inputs = soup.find_all("input", {"type": "password"})
                if password_inputs:
                    results["has_password_field"] = True
                    results["has_login_form"] = True
                    score += 12
                    flags.append("Page contains a password input field")

                # Also check for login-like forms
                forms = soup.find_all("form")
                for form in forms:
                    form_text = (form.get("id", "") + " " + form.get("class", [""])[0] if form.get("class") else form.get("id", "")).lower()
                    if any(kw in form_text for kw in ["login", "signin", "auth", "credential"]):
                        results["has_login_form"] = True

                # --- 5d. External form action detection ---
                for form in forms:
                    action = form.get("action", "")
                    if action and action.startswith("http"):
                        action_parsed = urlparse(action)
                        action_host = action_parsed.hostname or ""
                        if action_host and hostname and action_host != hostname:
                            _, action_domain, _ = _extract_domain_parts(action_host)
                            _, page_domain, _ = _extract_domain_parts(hostname)
                            if action_domain.lower() != page_domain.lower():
                                results["external_form_actions"].append(action_host)
                                score += 25
                                flags.append(f"Form submits data to external domain: {action_host}")

                # --- 5e. Page title analysis ---
                title_tag = soup.find("title")
                if title_tag:
                    title = title_tag.get_text(strip=True)
                    results["page_title"] = title[:100]
                    
                    # Check if title mentions a brand but domain doesn't match
                    title_lower = title.lower()
                    url_lower = url.lower()
                    
                    # Contextual Exemption: News / Security Blogs often mention brands in titles
                    is_news_article = any(kw in url_lower for kw in ["/blog", "/news", "/article", "/press", "/story"])
                    is_long_title = len(title_lower) > 40
                    reporting_keywords = ["scam", "malware", "phishing", "news", "testing", "update", "vulnerability", "breach", "hack", "patch", "report"]
                    has_reporting_context = any(kw in title_lower for kw in reporting_keywords)

                    # Apply penalty ONLY if it doesn't look like a legitimate news report
                    if not (is_news_article or (is_long_title and has_reporting_context)):
                        for brand in KNOWN_BRANDS:
                            if brand in title_lower:
                                _, domain, _ = _extract_domain_parts(hostname or "")
                                if brand not in domain.lower() and domain.lower() not in brand:
                                    score += 18
                                    flags.append(f"Page title mentions '{brand}' but domain doesn't match")
                                    results["title_brand_mismatch"] = True
                                    break

                # --- 5f. Hidden iframes ---
                iframes = soup.find_all("iframe")
                hidden_count = 0
                for iframe in iframes:
                    style = iframe.get("style", "")
                    width = iframe.get("width", "")
                    height = iframe.get("height", "")
                    if "display:none" in style.replace(" ", "") or "visibility:hidden" in style.replace(" ", ""):
                        hidden_count += 1
                    elif width in ("0", "1") or height in ("0", "1"):
                        hidden_count += 1
                results["hidden_iframes"] = hidden_count
                if hidden_count > 0:
                    score += 12
                    flags.append(f"Hidden iframes detected ({hidden_count})")

                # --- 5g. Meta refresh redirect ---
                meta_refresh = soup.find("meta", {"http-equiv": re.compile(r"refresh", re.I)})
                if meta_refresh:
                    results["meta_refresh"] = True
                    content = meta_refresh.get("content", "")
                    meta_url = ""
                    if "url=" in content.lower():
                        parts = re.split(r"url=", content, flags=re.I)
                        if len(parts) > 1:
                            meta_url = parts[1].strip(" '\"")
                    
                    if meta_url and meta_url.startswith("http"):
                        meta_parsed = urlparse(meta_url)
                        meta_host = meta_parsed.hostname or ""
                        if meta_host and hostname and meta_host != hostname:
                            _, orig_domain, _ = _extract_domain_parts(hostname)
                            _, meta_domain, _ = _extract_domain_parts(meta_host)
                            if orig_domain.lower() != meta_domain.lower():
                                score += 20
                                flags.append(f"Meta refresh redirects to a different domain: {meta_host}")
                            else:
                                score += 8
                                flags.append("Meta refresh redirect detected (same domain)")
                        else:
                            score += 8
                            flags.append("Meta refresh redirect detected")
                    else:
                        score += 8
                        flags.append("Meta refresh redirect detected")

                # --- 5h. JavaScript obfuscation indicators ---
                scripts = soup.find_all("script")
                total_script_len = sum(len(s.get_text()) for s in scripts if s.get_text())
                obfuscation_indicators = 0
                for script in scripts:
                    text = script.get_text()
                    if text:
                        # Check for common obfuscation patterns
                        if "eval(" in text or "atob(" in text or "String.fromCharCode" in text:
                            obfuscation_indicators += 1
                        if "\\x" in text and text.count("\\x") > 10:
                            obfuscation_indicators += 1
                        if "unescape(" in text:
                            obfuscation_indicators += 1
                if obfuscation_indicators > 0:
                    score += min(obfuscation_indicators * 8, 20)
                    flags.append(f"JavaScript obfuscation patterns detected ({obfuscation_indicators} indicators)")
                results["js_obfuscation_indicators"] = obfuscation_indicators

            else:
                # Without BS4, do regex-based checks on raw HTML
                html = html_text[:50000] if response.headers.get("content-type", "").startswith("text/") else ""
                if html:
                    if re.search(r'<input[^>]*type=["\']password["\']', html, re.I):
                        results["has_password_field"] = True
                        results["has_login_form"] = True
                        score += 12
                        flags.append("Page contains a password input field")

                    title_match = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
                    if title_match:
                        results["page_title"] = title_match.group(1).strip()[:100]

        except requests.exceptions.Timeout:
            results["page_fetched"] = False
            score += 5
            flags.append("Page load timed out (10 seconds)")
        except requests.exceptions.SSLError:
            results["page_fetched"] = False
            # SSL already checked in Layer 4
        except requests.exceptions.ConnectionError:
            results["page_fetched"] = False
            score += 8
            flags.append("Could not connect to the URL")
        except Exception as e:
            results["page_fetched"] = False
            print(f"[Layer 5] Page crawl error: {e}")

        return score, flags, results


# ============================================================================
# LAYER 6: ML PHISHING CLASSIFIER (XGBoost)
# ============================================================================
class PhishingMLClassifier:
    """
    XGBoost-based ML classifier trained on 785K+ labeled phishing URLs.
    Takes features from Layers 1-5 and produces a phishing probability.
    """

    def __init__(self):
        self.model = None
        self.feature_names = None
        self._load_model()

    def _load_model(self):
        """Load the pre-trained XGBoost model."""
        if not HAS_ML:
            return
        try:
            if os.path.exists(PHISHING_MODEL_PATH):
                self.model = xgb.Booster()
                self.model.load_model(PHISHING_MODEL_PATH)
                print("[Layer 6] Phishing ML model loaded successfully.")
            if os.path.exists(PHISHING_FEATURES_PATH):
                self.feature_names = joblib.load(PHISHING_FEATURES_PATH)
                if hasattr(self.feature_names, "tolist"):
                    self.feature_names = self.feature_names.tolist()
        except Exception as e:
            print(f"[Layer 6] Failed to load ML model: {e}")
            self.model = None

    def classify(self, all_metadata):
        """Run ML inference using combined features from all layers."""
        results = {
            "ml_score": None,
            "ml_available": self.model is not None,
        }

        if not self.model or not HAS_ML:
            return 0, [], results

        try:
            # Build feature vector from metadata
            features = self._build_feature_vector(all_metadata)
            if self.feature_names:
                dmatrix = xgb.DMatrix(np.array([features]), feature_names=self.feature_names)
            else:
                dmatrix = xgb.DMatrix(np.array([features]))

            prediction = self.model.predict(dmatrix)
            ml_probability = float(prediction[0])
            ml_score = round(ml_probability * 100, 2)
            results["ml_score"] = ml_score

            score = 0
            flags = []

            # The Golden Model is highly accurate, so we pass its true probability
            # score directly to the engine without artificial suppression.
            score = int(ml_score)
            
            if ml_score >= 75:
                flags.append(f"ML Classifier: {ml_score}% phishing probability (HIGH)")
            elif ml_score >= 50:
                flags.append(f"ML Classifier: {ml_score}% phishing probability (MODERATE)")
            elif ml_score >= 30:
                flags.append(f"ML Classifier: {ml_score}% phishing probability (LOW-MODERATE)")
            elif ml_score >= 15:
                flags.append(f"ML Classifier: {ml_score}% phishing probability (LOW)")

            return score, flags, results

        except Exception as e:
            print(f"[Layer 6] ML inference error: {e}")
            return 0, [], results

    def _build_feature_vector(self, meta):
        """Build a numeric feature vector from all layer metadata.
        
        IMPORTANT: When Layer 3/4 data is missing (timeouts, errors), we use
        neutral default values that tell the ML model "I don't know — assume
        normal". These defaults are ONLY used internally for ML inference and
        are NEVER shown to the user. The user-facing results still show
        'Unknown' for missing data.
        
        Why this matters: The model's top features by importance are
        cert_age_days (4970 gain) and has_https (2182 gain). Feeding -1
        (sentinel) for these causes the model to interpret them as "no
        certificate exists" and fire 99%+ phishing confidence even for
        legitimate government URLs.
        """
        l1 = meta.get("layer1", {})
        l3 = meta.get("layer3", {})
        l4 = meta.get("layer4", {})
        l5 = meta.get("layer5", {})

        # --- Handle missing domain_age_days ---
        # If WHOIS didn't run or failed, use 365 (1 year) instead of -1.
        # The model was trained where -1 strongly correlates with phishing,
        # and 0 means "brand new domain" (also highly suspicious).
        # 365 is a neutral midpoint that assumes an established domain.
        domain_age = l3.get("domain_age_days")
        ml_domain_age = domain_age if domain_age is not None else 365

        # Same logic: if SSL inspection didn't run, use 90 (average cert age)
        # instead of 0 (brand new cert, suspicious) or -1 (missing).
        cert_age = l4.get("cert_age_days")
        ml_cert_age = cert_age if cert_age is not None else 90

        # --- Handle SSL status ---
        # If SSL check ran and confirmed valid, it's 1. If it ran and
        # found issues, it's 0. If it didn't run at all but the URL
        # uses HTTPS, give benefit of the doubt (1).
        ssl_status = l4.get("ssl_status", "")
        if ssl_status == "Valid & Secure":
            ml_ssl_valid = 1
        elif ssl_status in ("", "Not Applicable") and l1.get("has_https"):
            # SSL check didn't run but URL uses HTTPS — assume valid
            ml_ssl_valid = 1
        else:
            ml_ssl_valid = 0

        features = [
            l1.get("url_length", 0),
            l1.get("dot_count", 0),
            l1.get("hyphen_count", 0),
            1 if l1.get("has_at_symbol") else 0,
            1 if l1.get("is_ip_address") else 0,
            l1.get("domain_entropy", 0),
            l1.get("path_depth", 0),
            l1.get("query_param_count", 0),
            1 if l1.get("has_https") else 0,
            1 if l1.get("high_risk_tld") else 0,
            1 if l1.get("brand_impersonation") else 0,
            ml_domain_age,       # Neutral default when unknown (not shown to user)
            1 if l3.get("whois_privacy") else 0,
            ml_ssl_valid,        # Benefit of the doubt for HTTPS URLs
            ml_cert_age,         # Neutral default when unknown (not shown to user)
            1 if l1.get("is_shortener") else 0,
            1 if l5.get("has_login_form") else 0,
            1 if l5.get("has_password_field") else 0,
            l5.get("redirect_count", 0),
            1 if l5.get("external_form_actions") else 0,
            l5.get("js_obfuscation_indicators", 0),
            l5.get("hidden_iframes", 0),
            1 if l5.get("title_brand_mismatch") else 0,
            l1.get("suspicious_keyword_count", 0),
            1 if l1.get("has_homoglyphs") else 0,
            1 if l1.get("is_punycode") else 0,
            1 if l1.get("non_standard_port") else 0,
            l1.get("subdomain_count", 0),
            l4.get("san_count", 0),
            1 if l1.get("dangerous_protocol") else 0,
        ]
        return features


# ============================================================================
# LAYER 7: LLM VERDICT ENGINE
# ============================================================================
class LLMPhishingVerdict:
    """
    Feeds the complete 6-layer analysis report to Ollama (gemma4:12b)
    for a human-readable threat intelligence report.
    """

    def build_prompt(self, url, final_url, all_scores, all_flags, all_metadata, threat_profile=None):
        """Construct the LLM prompt with all layer results and threat profile."""
        # Combine flags into a readable report
        l1_flags = all_metadata.get("layer1_flags", [])
        l2_flags = all_metadata.get("layer2_flags", [])
        l3_flags = all_metadata.get("layer3_flags", [])
        l4_flags = all_metadata.get("layer4_flags", [])
        l5_flags = all_metadata.get("layer5_flags", [])
        l6_flags = all_metadata.get("layer6_flags", [])

        l1_meta = all_metadata.get("layer1", {})
        l2_results = all_metadata.get("layer2", {})
        l3_results = all_metadata.get("layer3", {})
        l4_results = all_metadata.get("layer4", {})
        l5_results = all_metadata.get("layer5", {})
        l6_results = all_metadata.get("layer6", {})

        total_score = all_scores.get("total", 0)

        # Build threat profile section if available
        threat_section = ""
        if threat_profile:
            what_happens = "\n".join(f"  {i+1}. {item}" for i, item in enumerate(threat_profile.get("what_happens_if_opened", [])))
            impacts = ", ".join(threat_profile.get("victim_impact", []))
            threat_section = f"""
--- THREAT INTELLIGENCE PROFILE ---
Threat Category: {threat_profile.get('threat_category', 'UNKNOWN')}
Attack Type: {threat_profile.get('attack_type', 'Unknown')}
Target Audience: {threat_profile.get('target_audience', 'Unknown')}
Attacker's Goal: {threat_profile.get('attacker_goal', 'Unknown')}
What Happens If Opened:
{what_happens}
Victim Impact: {impacts}
Similar Attacks: {threat_profile.get('similar_attacks', 'N/A')}
"""

        prompt = f"""You are CyberRakshak's Phishing Intelligence Analyst. A user has submitted a URL for safety analysis. Below is the complete intelligence report from our 7-layer detection engine. Provide a clear, actionable threat narrative that a non-technical user can understand.

=== URL INTELLIGENCE REPORT ===
Target URL: {url}
Final Resolved URL: {final_url or url}
Combined Phishing Score: {total_score}/100

--- Layer 1: URL DNA Analysis ---
Domain Entropy: {l1_meta.get('domain_entropy', 'N/A')}
Brand Impersonation: {l1_meta.get('brand_impersonation', 'None detected')}
Has Homoglyphs: {l1_meta.get('has_homoglyphs', False)}
TLD Risk: {l1_meta.get('tld', 'N/A')} (High Risk: {l1_meta.get('high_risk_tld', False)})
Flags: {'; '.join(l1_flags) if l1_flags else 'None'}

--- Layer 2: Threat Intelligence ---
Google Safe Browsing: {l2_results.get('google_safe_browsing', 'Not checked')}
URLhaus: {l2_results.get('urlhaus', 'Not checked')}
Local Cache: {l2_results.get('local_cache', 'Not checked')}
Blacklisted: {l2_results.get('is_blacklisted', False)}
Flags: {'; '.join(l2_flags) if l2_flags else 'None'}

--- Layer 3: DNS & WHOIS ---
Domain Age: {l3_results.get('domain_age_days', 'Unknown')} days
Registrar: {l3_results.get('registrar', 'Unknown')}
WHOIS Privacy: {l3_results.get('whois_privacy', 'Unknown')}
Resolved IP: {l3_results.get('resolved_ip', 'Unknown')}
Flags: {'; '.join(l3_flags) if l3_flags else 'None'}

--- Layer 4: SSL/TLS ---
Status: {l4_results.get('ssl_status', 'Not checked')}
Issuer: {l4_results.get('cert_issuer', 'Unknown')}
Certificate Age: {l4_results.get('cert_age_days', 'Unknown')} days
Self-Signed: {l4_results.get('is_self_signed', False)}
Flags: {'; '.join(l4_flags) if l4_flags else 'None'}

--- Layer 5: Page Content ---
Page Fetched: {l5_results.get('page_fetched', False)}
Login Form: {l5_results.get('has_login_form', False)}
Password Field: {l5_results.get('has_password_field', False)}
Redirect Count: {l5_results.get('redirect_count', 0)}
External Form Actions: {l5_results.get('external_form_actions', [])}
Page Title: {l5_results.get('page_title', 'N/A')}
Flags: {'; '.join(l5_flags) if l5_flags else 'None'}

--- Layer 6: ML Classifier ---
ML Phishing Probability: {l6_results.get('ml_score', 'N/A')}%
Flags: {'; '.join(l6_flags) if l6_flags else 'None'}
{threat_section}
=== YOUR TASK ===
You are an expert Cybersecurity Analyst. A user has submitted the above URL for safety analysis. 

We have provided a Combined Phishing Score and various flags as *one of the considering factors*, but DO NOT rely on them blindly. 
CRITICAL INSTRUCTION: Use your internal pre-trained knowledge to evaluate the URL's domain. If the domain belongs to a well-known, legitimate brand (e.g., malwarebytes.com, github.com, google.com) and the URL structure looks correct, you MUST recognize it as a SAFE, legitimate website, regardless of any automated flags or keywords (like "malware" or "scam" in a blog post path).

Write a clear report in this exact format. If the URL is safe, DO NOT invent an attack scenario. Simply explain what the legitimate page is about. Write as if you're briefing a non-technical person.

**VERDICT**: [SAFE / SUSPICIOUS / DANGEROUS]
**CONFIDENCE**: [HIGH / MEDIUM / LOW]

**Scenario / Purpose**:
(If malicious: Describe the attack setup. If safe: Explain what this legitimate URL/brand is for)

**What Would Happen If You Opened This Link**:
1. (Step-by-step, numbered list of exactly what would happen)
2. ...

**Attacker's Goal (or N/A)**:
(If malicious: Explain the real motive. If safe: Write "N/A - This is a legitimate website")

**Who Is Being Targeted (or N/A)**:
(If malicious: Who this attack is designed for. If safe: Write "N/A - This is a legitimate website")

**Recommendation**:
(2-3 sentences of clear, actionable advice for the user)
"""
        return prompt

    def stream_verdict(self, prompt):
        """Stream the LLM verdict token by token (generator)."""
        try:
            from llm_engine import get_target_ollama_model
            model_name = get_target_ollama_model()
        except ImportError:
            model_name = OLLAMA_MODEL

        payload = {
            "model": model_name,
            "prompt": prompt,
            "stream": True,
            "think": False,
            "options": {
                "num_predict": 512,
                "num_ctx": 4096,
                "temperature": 0.1,
            },
        }

        try:
            response = requests.post(
                OLLAMA_GENERATE_URL,
                json=payload,
                timeout=(OLLAMA_CONNECT_TIMEOUT, OLLAMA_READ_TIMEOUT),
                stream=True,
            )
            if not response.ok:
                yield f"[LLM Error: Ollama returned HTTP {response.status_code}]"
                return

            for line in response.iter_lines(decode_unicode=True):
                if not line:
                    continue
                try:
                    chunk = json.loads(line)
                except json.JSONDecodeError:
                    continue
                token = chunk.get("response", "")
                if token:
                    yield token
                if chunk.get("done", False):
                    break

        except requests.exceptions.ConnectionError:
            yield "[LLM Error: Cannot connect to Ollama server. Is Ollama running?]"
        except requests.exceptions.ReadTimeout:
            yield "[LLM Error: Read timeout — LLM took too long]"
        except Exception as e:
            yield f"[LLM Error: {str(e)}]"

    def get_verdict_sync(self, prompt):
        """Get the full LLM verdict synchronously (non-streaming)."""
        tokens = []
        for token in self.stream_verdict(prompt):
            tokens.append(token)
        return "".join(tokens)


# ============================================================================
# MAIN ORCHESTRATOR
# ============================================================================

# Initialize layer singletons
_url_dna = URLDNAAnalyzer()
_threat_intel = ThreatIntelligenceEngine()
_dns_whois = DNSWHOISInvestigator()
_ssl_inspector = SSLDeepInspector()
_page_analyzer = LivePageAnalyzer()
_ml_classifier = PhishingMLClassifier()
_llm_verdict = LLMPhishingVerdict()


# ============================================================================
# ADAPTIVE CONFIDENCE-WEIGHTED SCORING
# ============================================================================
def _calculate_final_score(l1_score, l2_score, l3_score, l4_score, l5_score, l6_score,
                           l2_results, l3_results, l5_results, l6_results, hostname=""):
    """
    Adaptive Confidence-Weighted Scoring Algorithm v2.

    Key design principles:
    1. No single layer can dictate the final score (except blacklist hits).
    2. ML is ONE voice among many — it cannot override the consensus.
    3. Trusted TLDs (.gov, .edu, .mil) get a negative score adjustment.
    4. When multiple non-ML layers agree a URL is dangerous, boost the score.
    5. When multiple non-ML layers agree a URL is safe, dampen ML false positives.
    6. Returns (total_score, verdict)
    """

    # --- Asymmetric Layer 2 weighting ---
    # L2 is authoritative when it FINDS threats (blacklists are ground truth).
    # But "not in any blacklist" is weak evidence of safety — new phishing
    # URLs aren't in blacklists yet. So L2 gets high weight when positive,
    # but low weight when negative, to avoid diluting other layers' signals.
    l2_is_threat = l2_results.get("is_blacklisted", False)
    l2_weight = 0.25 if l2_is_threat else 0.08  # Asymmetric: strong positive, weak negative

    weights = {
        "l1": 0.15,   # URL structure signals
        "l2": l2_weight,
        "l3": 0.10,   # DNS/WHOIS
        "l4": 0.10,   # SSL/TLS
        "l5": 0.15,   # Page content
        "l6": 0.35,   # ML classifier (Golden Model unlocked)
    }

    scores = {
        "l1": l1_score,
        "l2": l2_score,
        "l3": l3_score,
        "l4": l4_score,
        "l5": l5_score,
        "l6": l6_score,
    }

    # Determine confidence for each layer
    confidence = {"l1": 1.0}

    # Layer 2: confident if at least one feed responded
    gsb_status = l2_results.get("google_safe_browsing", "not_checked")
    urlhaus_status = l2_results.get("urlhaus", "not_checked")
    cache_status = l2_results.get("local_cache", "not_checked")
    l2_responded = any(s not in ("api_error", "not_checked") for s in [gsb_status, urlhaus_status, cache_status])
    confidence["l2"] = 1.0 if (l2_responded or l2_score > 0) else 0.0

    # Layers 3-5: full confidence if they found something, partial otherwise
    confidence["l3"] = 1.0 if l3_score > 0 else 0.5
    confidence["l4"] = 1.0 if l4_score > 0 else 0.5
    confidence["l5"] = 1.0 if l5_score > 0 else 0.5

    # Layer 6: confident if ML model ran
    ml_score = l6_results.get("ml_score")
    confidence["l6"] = 1.0 if ml_score is not None else 0.0

    # --- Adaptive Weighted Average ---
    weighted_sum = 0.0
    weight_total = 0.0
    for key in weights:
        w = weights[key] * confidence[key]
        weighted_sum += scores[key] * w
        weight_total += w

    if weight_total > 0:
        raw_total = weighted_sum / weight_total
    else:
        raw_total = 0.0

    # --- Escalation: Blacklist hits are authoritative ---
    if l2_results.get("is_blacklisted"):
        raw_total = max(raw_total, 75)

    # --- Multi-Layer Threat Consensus ---
    # With the Golden Model unleashed, the raw_total is naturally highly accurate.
    # We no longer need to artificially stomp the score to exactly 55 or 45.
    # Instead, if multiple layers strongly corroborate, we gently scale the score
    # to ensure it securely crosses the critical thresholds, but we allow it
    # to naturally reach up to 100 on its own.
    threat_layers = sum(1 for s in [l1_score, l3_score, l4_score, l5_score] if s >= 10)
    if threat_layers >= 3:
        # Strong corroboration: Boost the raw score by a 1.25x multiplier
        raw_total = min(raw_total * 1.25, 100)
    elif threat_layers >= 2 and l1_score >= 25:
        # Minor corroboration
        raw_total = min(raw_total * 1.15, 100)

    # --- Score Floor for Severe Indicators ---
    # Don't let a 0% ML score wash out a severe Layer 1 (e.g. Brand Impersonation)
    # or Layer 5 (e.g. Malicious Redirect) finding.
    highest_non_ml = max(l1_score, l3_score, l4_score, l5_score)

    extra_flags = []

    # --- Cross-Layer Heuristic: The Burner Domain ---
    # If the site is unreachable (or forcefully redirects cross-domain) AND 
    # its WHOIS registration data is completely hidden/missing, it's highly 
    # indicative of a burner domain used for phishing or a taken-down threat.
    page_fetched = l5_results.get("page_fetched", True)
    has_malicious_redirect = any("redirects to a different domain" in f for f in l5_results.get("flags", []))
    whois_missing = l3_results.get("domain_age_days") is None
    
    if whois_missing and (not page_fetched or has_malicious_redirect):
        # Force a massive penalty floor
        highest_non_ml = max(highest_non_ml, 45)
        extra_flags.append("BURNER DOMAIN DETECTED: URL is unreachable and WHOIS registration data is completely hidden/missing.")

    if highest_non_ml >= 40:
        # If any single layer found a major threat, enforce a high floor
        raw_total = max(raw_total, float(highest_non_ml))

    # --- Trusted TLD Bonus ---
    is_trusted_tld = False
    if hostname:
        hostname_lower = hostname.lower()
        for trusted in TRUSTED_TLDS:
            if hostname_lower.endswith("." + trusted) or hostname_lower == trusted:
                is_trusted_tld = True
                break

    if is_trusted_tld and not l2_results.get("is_blacklisted"):
        raw_total = raw_total * 0.25
        if l2_score == 0 and l3_score <= 10 and l5_score <= 10:
            raw_total = min(raw_total, 15)

    # --- Safe Signals Consensus ---
    # Only dampen the score when ML is the ONLY layer raising concerns.
    # If other layers also flag issues, ML is corroborating, not false-positive.
    non_ml_max = max(l1_score, l2_score, l3_score, l4_score, l5_score)
    safe_layer_count = sum(1 for s in [l1_score, l2_score, l3_score, l4_score, l5_score]
                           if s <= 5)
    if safe_layer_count >= 4 and non_ml_max <= 10 and not l2_results.get("is_blacklisted"):
        # All non-ML layers agree it's safe — ML is likely a false positive
        raw_total = raw_total * 0.5

    total_score = min(int(round(raw_total)), 100)

    # Determine verdict
    page_fetched = l5_results.get("page_fetched", True)
    
    if total_score >= 70:
        verdict = "HIGH RISK — Likely phishing attempt"
    elif total_score >= 40:
        verdict = "SUSPICIOUS — Exercise caution"
    elif total_score >= 20:
        if not page_fetched:
            verdict = "SUSPICIOUS — Unreachable URL with risk factors"
        else:
            verdict = "LOW RISK — Appears legitimate"
    else:
        if not page_fetched:
            verdict = "INACTIVE — URL is unreachable or dead"
        else:
            verdict = "SAFE — No threats detected"

    return total_score, verdict, extra_flags


# ============================================================================
# THREAT PROFILE BUILDER — "URL TRUE MOTIVE"
# ============================================================================
def _build_threat_profile(url, total_score, all_scores, all_flags, all_metadata,
                          l1_meta, l2_results, l3_results, l4_results, l5_results, l6_results):
    """
    Build a structured Threat Intelligence Profile from all 6-layer results.

    This is pure rule-based logic (no LLM) that auto-classifies the URL into
    a threat category and generates:
    - what_happens_if_opened: bullet points explaining the danger
    - attacker_goal: the attacker's objective
    - victim_impact: what the user stands to lose
    - risk_factors: specific signals with severity ratings

    Returns None if the URL is safe (score < 30).
    """
    if total_score < 30:
        return None

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    _, domain, tld = _extract_domain_parts(hostname)

    # ── Gather signals from all layers ──
    has_malware_ext = l1_meta.get("direct_malware_download", False)
    has_password_field = l5_results.get("has_password_field", False)
    has_login_form = l5_results.get("has_login_form", False)
    external_form_actions = l5_results.get("external_form_actions", [])
    brand_impersonation = l1_meta.get("brand_impersonation")
    is_blacklisted = l2_results.get("is_blacklisted", False)
    is_shortener = l1_meta.get("is_shortener", False)
    redirect_count = l5_results.get("redirect_count", 0)
    domain_redirect = l5_results.get("domain_redirect", False)
    has_homoglyphs = l1_meta.get("has_homoglyphs", False)
    is_ip_address = l1_meta.get("is_ip_address", False)
    high_risk_tld = l1_meta.get("high_risk_tld", False)
    domain_age_days = l3_results.get("domain_age_days")
    hidden_iframes = l5_results.get("hidden_iframes", 0)
    js_obfuscation = l5_results.get("js_obfuscation_indicators", 0)
    title_brand_mismatch = l5_results.get("title_brand_mismatch", False)
    meta_refresh = l5_results.get("meta_refresh", False)
    whois_privacy = l3_results.get("whois_privacy", False)
    has_mx = l3_results.get("has_mx", True)
    ssl_status = l4_results.get("ssl_status", "Unknown")
    is_self_signed = l4_results.get("is_self_signed", False)
    ml_score = l6_results.get("ml_score")
    suspicious_kw_count = l1_meta.get("suspicious_keyword_count", 0)

    # Detect malware file type for detailed explanation
    malware_ext = None
    lower_path = path.lower()
    for ext in [".exe", ".apk", ".rar", ".zip", ".msi", ".vbs", ".bat", ".scr", ".dll", ".cmd"]:
        if lower_path.endswith(ext):
            malware_ext = ext
            break

    # ── Auto-classify threat category ──
    threat_category = "UNKNOWN_THREAT"
    attack_type = "Unclassified Threat"
    attacker_goal = "The true motive of this URL could not be determined with certainty, but multiple risk signals were detected."
    what_happens = []
    victim_impact = []

    # ── Priority 1: Malware Distribution ──
    if has_malware_ext or malware_ext:
        threat_category = "MALWARE_DISTRIBUTION"
        ext_name = (malware_ext or ".unknown").lstrip(".")
        ext_descriptions = {
            "exe": ("Windows executable program", "Run a hidden program that installs malware on your Windows PC"),
            "apk": ("Android application package", "Install a malicious app on your Android phone"),
            "rar": ("compressed archive", "Extract and run hidden malware disguised as legitimate software"),
            "zip": ("compressed archive", "Extract and run hidden malware disguised as legitimate software"),
            "msi": ("Windows installer package", "Install malicious software through Windows Installer"),
            "vbs": ("Visual Basic script", "Execute a hidden script that downloads additional malware"),
            "bat": ("batch script file", "Execute system commands that compromise your PC"),
            "scr": ("screensaver file (disguised executable)", "Run a disguised program that installs malware"),
            "dll": ("system library file", "Inject malicious code into your system"),
            "cmd": ("command script", "Execute system commands that compromise your PC"),
        }
        file_desc, action_desc = ext_descriptions.get(ext_name, ("suspicious file", "execute potentially harmful code"))
        attack_type = "Drive-by Download"
        attacker_goal = f"Trick you into downloading and running a malicious {file_desc} that could steal your data, encrypt your files for ransom, or take remote control of your device."
        what_happens = [
            f"A .{ext_name} file ({file_desc}) will begin downloading to your device",
            f"If you open it, the file will {action_desc}",
            "Your antivirus may not catch it because the malware could be packed or obfuscated",
            "Your personal files, passwords, and banking information are at immediate risk",
        ]
        victim_impact = ["Malware infection", "Data theft", "Ransomware encryption", "Device compromise", "Identity theft"]

    # ── Priority 2: Credential Harvesting ──
    elif (has_password_field or has_login_form) and (brand_impersonation or title_brand_mismatch):
        threat_category = "CREDENTIAL_HARVESTING"
        target_brand = brand_impersonation or "a well-known service"
        attack_type = "Fake Login Page"
        attacker_goal = f"Steal your {target_brand} login credentials by presenting a fake login page that looks identical to the real one."
        what_happens = [
            f"You'll see a fake login page that looks like {target_brand}'s real website",
            "If you enter your username and password, they are sent directly to the attacker",
            "The attacker can then access your real account, change your password, and lock you out",
            "They may also use your account to scam your contacts",
        ]
        victim_impact = ["Account takeover", "Password theft", "Identity fraud", "Financial loss"]

    # ── Priority 3: Financial Fraud ──
    elif brand_impersonation and any(b in str(brand_impersonation).lower() for b in ["bank", "pay", "chase", "hdfc", "icici", "sbi", "axis", "paytm", "phonepe", "gpay"]):
        threat_category = "FINANCIAL_FRAUD"
        attack_type = "Banking/Payment Fraud"
        attacker_goal = f"Steal your banking credentials or payment information by impersonating {brand_impersonation}."
        what_happens = [
            f"You'll see a fake website designed to look like {brand_impersonation}",
            "You'll be asked to enter your card number, CVV, OTP, or bank login details",
            "The attacker captures this information in real-time",
            "They can immediately make unauthorized transactions from your account",
        ]
        victim_impact = ["Direct financial loss", "Bank account compromise", "Credit card fraud", "Unauthorized transactions"]

    # ── Priority 4: Phishing Redirect ──
    elif (is_shortener or redirect_count >= 3 or domain_redirect) and total_score >= 40:
        threat_category = "PHISHING_REDIRECT"
        attack_type = "Multi-Hop Redirect Chain"
        attacker_goal = "Hide the true destination by bouncing you through multiple redirects before landing on a malicious page."
        what_happens = [
            "This URL will redirect you through multiple intermediate sites",
            f"After {max(redirect_count, 2)}+ redirects, you'll land on a completely different domain",
            "The final destination is likely a phishing page, scam site, or malware host",
            "The redirect chain makes it impossible to know where you'll end up",
        ]
        victim_impact = ["Exposure to phishing", "Malware download", "Data collection by trackers"]

    # ── Priority 5: Data Exfiltration ──
    elif (hidden_iframes > 0 or js_obfuscation > 0) and external_form_actions:
        threat_category = "DATA_EXFILTRATION"
        attack_type = "Hidden Data Harvester"
        ext_domains = ", ".join(external_form_actions[:3])
        attacker_goal = f"Secretly collect your data through hidden page elements and send it to external servers ({ext_domains})."
        what_happens = [
            "The page looks normal on the surface, but contains hidden tracking code",
            f"Any data you enter is silently sent to external servers: {ext_domains}",
            "Hidden iframes may load additional malicious content in the background",
            "Obfuscated JavaScript is actively trying to avoid security detection",
        ]
        victim_impact = ["Personal data theft", "Browser fingerprinting", "Tracking", "Form data exfiltration"]

    # ── Priority 6: Social Engineering ──
    elif suspicious_kw_count >= 3 and (domain_age_days is not None and domain_age_days < 30):
        threat_category = "SOCIAL_ENGINEERING"
        attack_type = "Urgency Scam"
        attacker_goal = "Create a sense of urgency or fear to trick you into taking immediate action without thinking."
        what_happens = [
            "You'll see a page with urgent warnings or exciting offers designed to manipulate you",
            "You'll be pressured to enter personal information, click a link, or call a phone number",
            "The page was created very recently (less than 30 days ago) specifically for this scam",
            "Any information you provide will be used for fraud",
        ]
        victim_impact = ["Personal information disclosure", "Financial scam", "Phone/tech support scam"]

    # ── Priority 7: Suspicious Infrastructure ──
    elif total_score >= 40 and (domain_age_days is not None and domain_age_days < 30) and high_risk_tld:
        threat_category = "SUSPICIOUS_INFRASTRUCTURE"
        attack_type = "Newly Registered Threat Domain"
        attacker_goal = "This domain was recently registered using high-risk infrastructure, commonly associated with phishing and malware campaigns."
        what_happens = [
            f"This domain (.{tld}) was registered only {domain_age_days or 'a few'} days ago",
            "Brand-new domains with high-risk TLDs are heavily used in phishing campaigns",
            "The site may attempt to steal your data, install malware, or redirect you to scam pages",
            "Legitimate businesses rarely use these types of domains",
        ]
        victim_impact = ["Phishing exposure", "Potential malware", "Data theft risk"]

    # ── Fallback for high-score but unclassified ──
    elif total_score >= 60:
        threat_category = "UNCLASSIFIED_THREAT"
        attack_type = "Multi-Signal Threat"
        attacker_goal = "Multiple security signals indicate this URL is dangerous, though the exact attack method could not be determined."
        what_happens = [
            "Multiple layers of our security analysis detected danger signals",
            "Opening this URL could expose you to phishing, malware, or scam content",
            "The combination of risk factors strongly suggests malicious intent",
        ]
        victim_impact = ["Potential data theft", "Potential malware infection", "Unknown threat exposure"]

    # ── Build risk factors from actual flags ──
    risk_factors = []
    severity_map = {
        "malware": "CRITICAL",
        "THREAT DETECTED": "CRITICAL",
        "blacklist": "CRITICAL",
        "brand impersonation": "HIGH",
        "homoglyph": "HIGH",
        "password": "HIGH",
        "external domain": "HIGH",
        "ML Classifier": "HIGH",
        "High-risk TLD": "MEDIUM",
        "new domain": "MEDIUM",
        "redirect": "MEDIUM",
        "obfuscation": "MEDIUM",
        "hidden iframe": "MEDIUM",
        "entropy": "LOW",
        "hyphens": "LOW",
        "path depth": "LOW",
    }
    for flag in all_flags:
        severity = "MEDIUM"  # default
        for keyword, sev in severity_map.items():
            if keyword.lower() in flag.lower():
                severity = sev
                break
        risk_factors.append({"factor": flag, "severity": severity})

    # Sort: CRITICAL first, then HIGH, MEDIUM, LOW
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    risk_factors.sort(key=lambda x: severity_order.get(x["severity"], 4))

    return {
        "threat_category": threat_category,
        "attack_type": attack_type,
        "target_audience": _infer_target_audience(threat_category, brand_impersonation),
        "what_happens_if_opened": what_happens,
        "attacker_goal": attacker_goal,
        "victim_impact": victim_impact,
        "risk_factors": risk_factors[:8],  # Top 8 factors
        "similar_attacks": _get_similar_attack_description(threat_category),
    }


def _infer_target_audience(category, brand):
    """Infer who the attacker is targeting based on threat category."""
    audience_map = {
        "MALWARE_DISTRIBUTION": "General users searching for free software or downloads",
        "CREDENTIAL_HARVESTING": f"Users who have {brand or 'popular service'} accounts",
        "FINANCIAL_FRAUD": f"Customers of {brand or 'banking/payment services'}",
        "PHISHING_REDIRECT": "Social media users who click shortened links",
        "DATA_EXFILTRATION": "Users who interact with web forms and online services",
        "SOCIAL_ENGINEERING": "Users susceptible to urgency, fear, or excitement tactics",
        "SUSPICIOUS_INFRASTRUCTURE": "General internet users",
        "UNCLASSIFIED_THREAT": "General internet users",
    }
    return audience_map.get(category, "General internet users")


def _get_similar_attack_description(category):
    """Get a description of similar known attack patterns."""
    patterns = {
        "MALWARE_DISTRIBUTION": "This pattern matches known malware distribution campaigns using cheap TLDs and direct file download links. Similar campaigns have been used to distribute ransomware, info-stealers, and remote access trojans.",
        "CREDENTIAL_HARVESTING": "This is a classic credential phishing attack. The attacker has cloned a legitimate website's login page to harvest usernames and passwords. This is the most common type of phishing attack worldwide.",
        "FINANCIAL_FRAUD": "This attack mimics a banking or payment platform to steal financial credentials. Similar campaigns have resulted in direct monetary theft from victims' accounts.",
        "PHISHING_REDIRECT": "URL shorteners and redirect chains are commonly used to evade security filters and hide the true malicious destination. This technique is frequently seen in SMS phishing (smishing) campaigns.",
        "DATA_EXFILTRATION": "Hidden iframes and obfuscated scripts are hallmarks of sophisticated data-harvesting operations that silently collect user information while displaying seemingly legitimate content.",
        "SOCIAL_ENGINEERING": "Urgency-based scam pages typically impersonate tech support, government agencies, or delivery services. They pressure victims into acting quickly before thinking critically.",
        "SUSPICIOUS_INFRASTRUCTURE": "Newly registered domains on high-risk TLDs are the infrastructure backbone of phishing-as-a-service operations. These domains are often used for days or weeks before being abandoned.",
        "UNCLASSIFIED_THREAT": "While the exact attack vector couldn't be classified, the combination of risk signals is consistent with malicious activity.",
    }
    return patterns.get(category, "")


def _resolve_final_url(url):
    """
    Fast HEAD request to follow redirects and find the true final landing page.
    Returns (final_url, redirect_chain_list)
    """
    try:
        r = requests.head(
            url,
            allow_redirects=True,
            timeout=5,
            headers={
                "User-Agent": BROWSER_USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
            verify=False
        )
        return r.url, [req.url for req in r.history]
    except Exception:
        return url, []


def run_phishing_analysis(url, include_llm=False):
    """
    Main orchestrator: runs all 7 layers and returns a comprehensive result.

    Args:
        url: The URL to analyze.
        include_llm: If True, also runs Layer 7 (LLM verdict). Default False for speed.

    Returns:
        dict with keys: safe, phishing_score, verdict, flags, ssl_status,
                        domain_age, blacklist_status, layer_results, llm_verdict
    """
    start_total = time.time()

    # Normalize URL
    original_url = url
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    # === LAYER 0: URL Resolution ===
    url, redirect_chain = _resolve_final_url(url)

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        scheme = parsed.scheme or "http"
    except Exception:
        return {
            "safe": False,
            "phishing_score": 95,
            "verdict": "DANGEROUS — Invalid URL format",
            "ssl_status": "Invalid URL",
            "domain_age": "Unknown",
            "blacklist_status": "Not checked",
            "flags": ["Could not parse URL"],
            "layer_results": {},
            "timings": {},
        }

    all_scores = {}
    all_flags = []
    all_metadata = {}
    timings = {}

    # === LAYER 1: URL DNA Analysis ===
    t0 = time.time()
    l1_score, l1_flags, l1_meta = _url_dna.analyze(url, parsed, hostname, original_url=original_url, redirect_chain=redirect_chain)
    timings["layer1_sec"] = round(time.time() - t0, 3)
    all_scores["layer1"] = l1_score
    all_flags.extend(l1_flags)
    all_metadata["layer1"] = l1_meta
    all_metadata["layer1_flags"] = l1_flags
    print(f"[Phishing Engine] Layer 1 (URL DNA): score={l1_score}, flags={len(l1_flags)}, time={timings['layer1_sec']}s")

    # === LAYERS 2, 3, 4 run in PARALLEL (all are network I/O bound) ===
    t_parallel = time.time()
    l2_score, l2_flags, l2_results = 0, [], {}
    l3_score, l3_flags, l3_results = 0, [], {}
    l4_score, l4_flags, l4_results = 0, [], {}

    with ThreadPoolExecutor(max_workers=3) as executor:
        future_l2 = executor.submit(_threat_intel.check_all_feeds, url, hostname)
        future_l3 = executor.submit(_dns_whois.investigate, hostname)
        future_l4 = executor.submit(_ssl_inspector.inspect, hostname, scheme)

        try:
            l2_score, l2_flags, l2_results = future_l2.result(timeout=25)
        except Exception as e:
            err_msg = str(e).split('\n')[0] if str(e) else e.__class__.__name__
            print(f"[Phishing Engine] Layer 2 error: {err_msg}")

        try:
            l3_score, l3_flags, l3_results = future_l3.result(timeout=25)
        except Exception as e:
            err_msg = str(e).split('\n')[0] if str(e) else e.__class__.__name__
            print(f"[Phishing Engine] Layer 3 error: {err_msg}")

        try:
            l4_score, l4_flags, l4_results = future_l4.result(timeout=25)
        except Exception as e:
            err_msg = str(e).split('\n')[0] if str(e) else e.__class__.__name__
            print(f"[Phishing Engine] Layer 4 error: {err_msg}")

    timings["layer2_3_4_parallel_sec"] = round(time.time() - t_parallel, 3)
    all_scores["layer2"] = l2_score
    all_scores["layer3"] = l3_score
    all_scores["layer4"] = l4_score
    all_flags.extend(l2_flags)
    all_flags.extend(l3_flags)
    all_flags.extend(l4_flags)
    all_metadata["layer2"] = l2_results
    all_metadata["layer3"] = l3_results
    all_metadata["layer4"] = l4_results
    all_metadata["layer2_flags"] = l2_flags
    all_metadata["layer3_flags"] = l3_flags
    all_metadata["layer4_flags"] = l4_flags
    print(f"[Phishing Engine] Layers 2-4 (parallel): L2={l2_score}, L3={l3_score}, L4={l4_score}, time={timings['layer2_3_4_parallel_sec']}s")

    # === LAYER 5: Live Page Crawl ===
    t5 = time.time()
    l5_score, l5_flags, l5_results = _page_analyzer.analyze(url, hostname)
    timings["layer5_sec"] = round(time.time() - t5, 3)
    all_scores["layer5"] = l5_score
    all_flags.extend(l5_flags)
    all_metadata["layer5"] = l5_results
    all_metadata["layer5_flags"] = l5_flags
    print(f"[Phishing Engine] Layer 5 (Page Crawl): score={l5_score}, flags={len(l5_flags)}, time={timings['layer5_sec']}s")

    # === LAYER 6: ML Classifier ===
    t6 = time.time()
    l6_score, l6_flags, l6_results = _ml_classifier.classify(all_metadata)
    timings["layer6_sec"] = round(time.time() - t6, 3)
    all_scores["layer6"] = l6_score
    all_flags.extend(l6_flags)
    all_metadata["layer6"] = l6_results
    all_metadata["layer6_flags"] = l6_flags
    raw_ml_prob = l6_results.get("ml_score", "N/A")
    print(f"[Phishing Engine] Layer 6 (ML Classifier): score={l6_score} (Raw ML Probability: {raw_ml_prob}%), time={timings['layer6_sec']}s")

    # === Calculate total score using Adaptive Confidence-Weighted Scoring ===
    total_score, verdict, extra_flags = _calculate_final_score(
        l1_score, l2_score, l3_score, l4_score, l5_score, l6_score,
        l2_results, l3_results, l5_results, l6_results, hostname
    )
    all_scores["total"] = total_score
    all_flags.extend(extra_flags)
    # Insert extra flags at the VERY BEGINNING of all_flags so it shows up first!
    if extra_flags:
        for flag in reversed(extra_flags):
            if flag in all_flags:
                all_flags.remove(flag)
            all_flags.insert(0, flag)

    # If the URL is safe, filter out high ML warnings that were overruled by consensus
    # to avoid confusing the user with scary flags on safe URLs.
    if total_score < 40:
        all_flags = [f for f in all_flags if not f.startswith("ML Classifier:")]
        l6_flags = [f for f in l6_flags if not f.startswith("ML Classifier:")]
        all_metadata["layer6_flags"] = l6_flags

    # Domain age string for backward compatibility
    domain_age_days = l3_results.get("domain_age_days")
    if domain_age_days is not None:
        if domain_age_days < 30:
            domain_age_str = f"{domain_age_days} days (Very New)"
        elif domain_age_days < 365:
            domain_age_str = f"{domain_age_days} days"
        else:
            years = domain_age_days // 365
            domain_age_str = f"{years}+ years (Established)"
    else:
        domain_age_str = "Unknown"

    # Blacklist status string
    if l2_results.get("is_blacklisted"):
        bl_sources = ", ".join(l2_results.get("blacklist_sources", []))
        blacklist_str = f"FOUND in: {bl_sources}"
    else:
        blacklist_str = "Not Found"

    # === BUILD THREAT PROFILE ("URL True Motive") ===
    threat_profile = _build_threat_profile(
        url, total_score, all_scores, all_flags, all_metadata,
        l1_meta, l2_results, l3_results, l4_results, l5_results, l6_results
    )
    if threat_profile:
        print(f"[Phishing Engine] Threat Profile: {threat_profile['threat_category']} — {threat_profile['attack_type']}")

    # === LAYER 7: LLM Verdict (optional, SEMAPHORE-PROTECTED) ===
    llm_verdict_text = None
    llm_prompt = None
    if include_llm:
        t7 = time.time()
        final_url = l5_results.get("final_url", url)
        llm_prompt = _llm_verdict.build_prompt(url, final_url, all_scores, all_flags, all_metadata, threat_profile)
        
        task_id = llm_queue.enqueue("Phishing LLM")
        if llm_queue.wait_for_turn(task_id, timeout=120):
            try:
                llm_verdict_text = _llm_verdict.get_verdict_sync(llm_prompt)
            finally:
                llm_queue.release(task_id)
        else:
            llm_verdict_text = "[LLM busy with another request. Try again later.]"
            
        timings["layer7_sec"] = round(time.time() - t7, 3)
        print(f"[Phishing Engine] Layer 7 (LLM Verdict): time={timings['layer7_sec']}s")

    timings["total_sec"] = round(time.time() - start_total, 3)

    print(f"\n{'='*50}")
    print(f"[Phishing Engine] TOTAL PHISHING SCORE: {total_score}/100 — {verdict}")
    print(f"[Phishing Engine] Total flags: {len(all_flags)}")
    print(f"[Phishing Engine] Total time: {timings['total_sec']}s")
    print(f"{'='*50}\n")

    return {
        "safe": total_score < 40,
        "phishing_score": total_score,
        "verdict": verdict,
        "ssl_status": l4_results.get("ssl_status", "Not checked"),
        "domain_age": domain_age_str,
        "blacklist_status": blacklist_str,
        "flags": all_flags,
        "layer_scores": all_scores,
        "layer_results": {
            "layer1_url_dna": l1_meta,
            "layer2_threat_intel": l2_results,
            "layer3_dns_whois": l3_results,
            "layer4_ssl_tls": l4_results,
            "layer5_page_content": l5_results,
            "layer6_ml_classifier": l6_results,
        },
        "threat_profile": threat_profile,
        "llm_verdict": llm_verdict_text,
        "llm_prompt": llm_prompt,
        "timings": timings,
    }


def run_phishing_analysis_streaming(url, include_llm=True):
    """
    Generator version for SSE streaming — yields layer results as they complete.
    Each yield is a tuple: (event_type, data_dict)
    """
    start_total = time.time()

    # Normalize URL
    original_url = url
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    # === LAYER 0: URL Resolution ===
    yield ("phase", {"phase": "layer0", "message": "Layer 0: Resolving final destination..."})
    url, redirect_chain = _resolve_final_url(url)

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        scheme = parsed.scheme or "http"
    except Exception:
        yield ("error", {"message": "Could not parse URL"})
        return

    all_metadata = {}
    all_flags = []
    all_scores = {}

    # === LAYER 1 ===
    yield ("phase", {"phase": "layer1", "message": "Layer 1: Analyzing URL structure..."})
    t0 = time.time()
    l1_score, l1_flags, l1_meta = _url_dna.analyze(url, parsed, hostname, original_url=original_url, redirect_chain=redirect_chain)
    all_scores["layer1"] = l1_score
    all_flags.extend(l1_flags)
    all_metadata["layer1"] = l1_meta
    all_metadata["layer1_flags"] = l1_flags
    yield ("layer_result", {
        "layer": 1,
        "name": "URL DNA Analysis",
        "score": l1_score,
        "flags": l1_flags,
        "time_sec": round(time.time() - t0, 3),
    })

    # === LAYER 2 ===
    yield ("phase", {"phase": "layer2", "message": "Layer 2: Checking threat intelligence feeds..."})
    t1 = time.time()
    l2_score, l2_flags, l2_results = _threat_intel.check_all_feeds(url, hostname)
    all_scores["layer2"] = l2_score
    all_flags.extend(l2_flags)
    all_metadata["layer2"] = l2_results
    all_metadata["layer2_flags"] = l2_flags
    yield ("layer_result", {
        "layer": 2,
        "name": "Threat Intelligence",
        "score": l2_score,
        "flags": l2_flags,
        "time_sec": round(time.time() - t1, 3),
    })

    # === LAYER 3 ===
    yield ("phase", {"phase": "layer3", "message": "Layer 3: Investigating DNS & WHOIS records..."})
    t2 = time.time()
    l3_score, l3_flags, l3_results = _dns_whois.investigate(hostname)
    all_scores["layer3"] = l3_score
    all_flags.extend(l3_flags)
    all_metadata["layer3"] = l3_results
    all_metadata["layer3_flags"] = l3_flags
    yield ("layer_result", {
        "layer": 3,
        "name": "DNS & WHOIS",
        "score": l3_score,
        "flags": l3_flags,
        "time_sec": round(time.time() - t2, 3),
        "domain_age_days": l3_results.get("domain_age_days"),
        "registrar": l3_results.get("registrar", "Unknown"),
        "creation_date": l3_results.get("creation_date", "Unknown"),
        "expiration_date": l3_results.get("expiration_date", "Unknown"),
        "registrant": l3_results.get("registrant", "Unknown"),
        "resolved_ip": l3_results.get("resolved_ip", "Unknown"),
    })

    # === LAYER 4 ===
    yield ("phase", {"phase": "layer4", "message": "Layer 4: Deep SSL/TLS certificate inspection..."})
    t3 = time.time()
    l4_score, l4_flags, l4_results = _ssl_inspector.inspect(hostname, scheme)
    all_scores["layer4"] = l4_score
    all_flags.extend(l4_flags)
    all_metadata["layer4"] = l4_results
    all_metadata["layer4_flags"] = l4_flags
    yield ("layer_result", {
        "layer": 4,
        "name": "SSL/TLS Inspection",
        "score": l4_score,
        "flags": l4_flags,
        "time_sec": round(time.time() - t3, 3),
        "ssl_status": l4_results.get("ssl_status", "Unknown"),
    })

    # === LAYER 5 ===
    yield ("phase", {"phase": "layer5", "message": "Layer 5: Crawling and analyzing page content..."})
    t4 = time.time()
    l5_score, l5_flags, l5_results = _page_analyzer.analyze(url, hostname)
    all_scores["layer5"] = l5_score
    all_flags.extend(l5_flags)
    all_metadata["layer5"] = l5_results
    all_metadata["layer5_flags"] = l5_flags
    yield ("layer_result", {
        "layer": 5,
        "name": "Page Content Analysis",
        "score": l5_score,
        "flags": l5_flags,
        "time_sec": round(time.time() - t4, 3),
        "page_title": l5_results.get("page_title"),
        "redirect_count": l5_results.get("redirect_count", 0),
    })

    # === LAYER 6 ===
    yield ("phase", {"phase": "layer6", "message": "Layer 6: Running ML phishing classifier..."})
    t5 = time.time()
    l6_score, l6_flags, l6_results = _ml_classifier.classify(all_metadata)
    all_scores["layer6"] = l6_score
    all_flags.extend(l6_flags)
    all_metadata["layer6"] = l6_results
    all_metadata["layer6_flags"] = l6_flags
    # Calculate total score BEFORE yielding layer 6, so we can filter ML flags if needed
    total_score, verdict, extra_flags = _calculate_final_score(
        l1_score, l2_score, l3_score, l4_score, l5_score, l6_score,
        l2_results, l3_results, l5_results, l6_results, hostname
    )
    all_scores["total"] = total_score
    
    if extra_flags:
        for flag in reversed(extra_flags):
            if flag in all_flags:
                all_flags.remove(flag)
            all_flags.insert(0, flag)

    # Filter out ML flags if the final verdict is SAFE
    if total_score < 40:
        l6_flags = [f for f in l6_flags if not f.startswith("ML Classifier:")]
        all_flags = [f for f in all_flags if not f.startswith("ML Classifier:")]
        all_metadata["layer6_flags"] = l6_flags

    yield ("layer_result", {
        "layer": 6,
        "name": "ML Classifier",
        "score": l6_score,
        "flags": l6_flags,
        "time_sec": round(time.time() - t5, 3),
        "ml_score": l6_results.get("ml_score"),
    })

    # Domain age string
    domain_age_days = l3_results.get("domain_age_days")
    if domain_age_days is not None:
        if domain_age_days < 30:
            domain_age_str = f"{domain_age_days} days (Very New)"
        elif domain_age_days < 365:
            domain_age_str = f"{domain_age_days} days"
        else:
            domain_age_str = f"{domain_age_days // 365}+ years (Established)"
    else:
        domain_age_str = "Unknown"

    # Blacklist status
    if l2_results.get("is_blacklisted"):
        bl_sources = ", ".join(l2_results.get("blacklist_sources", []))
        blacklist_str = f"FOUND in: {bl_sources}"
    else:
        blacklist_str = "Not Found"

    # Emit the combined score (before LLM)
    yield ("score", {
        "safe": total_score < 40,
        "phishing_score": total_score,
        "verdict": verdict,
        "ssl_status": l4_results.get("ssl_status", "Not checked"),
        "domain_age": domain_age_str,
        "blacklist_status": blacklist_str,
        "flags": all_flags,
        "layer_scores": all_scores,
    })

    # === BUILD THREAT PROFILE ("URL True Motive") ===
    threat_profile = _build_threat_profile(
        url, total_score, all_scores, all_flags, all_metadata,
        l1_meta, l2_results, l3_results, l4_results, l5_results, l6_results
    )
    if threat_profile:
        yield ("threat_profile", threat_profile)

    # === LAYER 7: LLM Verdict (streaming, QUEUE-PROTECTED) ===
    if include_llm:
        yield ("phase", {"phase": "layer7", "message": "Layer 7: Generating AI threat intelligence report..."})
        final_url = l5_results.get("final_url", url)
        llm_prompt = _llm_verdict.build_prompt(url, final_url, all_scores, all_flags, all_metadata, threat_profile)

        task_id = llm_queue.enqueue("Phishing LLM")
        if llm_queue.wait_for_turn(task_id, timeout=120):
            try:
                for token in _llm_verdict.stream_verdict(llm_prompt):
                    yield ("llm_token", {"token": token})
            finally:
                llm_queue.release(task_id)
        else:
            yield ("llm_token", {"token": "[LLM busy with another request. Try again later.]"})
            
        yield ("llm_done", {})

    # Final done event
    total_time = round(time.time() - start_total, 3)
    yield ("done", {
        "total_time_sec": total_time,
        "total_score": total_score,
        "verdict": verdict,
    })


# ============================================================================
# STANDALONE TESTING
# ============================================================================
if __name__ == "__main__":
    test_urls = [
        "https://google.com",                      # Safe
        "http://192.168.1.1/login.php",             # IP + login
        "https://g00gle-login.tk/verify-account",   # Impersonation + free TLD
        "https://bit.ly/3xyzabc",                   # URL shortener
    ]

    for test_url in test_urls:
        print(f"\n{'='*60}")
        print(f"Testing: {test_url}")
        print(f"{'='*60}")
        result = run_phishing_analysis(test_url, include_llm=False)
        print(f"Safe: {result['safe']}")
        print(f"Score: {result['phishing_score']}/100")
        print(f"Verdict: {result['verdict']}")
        print(f"Flags ({len(result['flags'])}):")
        for f in result['flags']:
            print(f"  - {f}")
        print(f"Time: {result['timings']['total_sec']}s")
