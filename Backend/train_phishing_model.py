"""
==============================================================================
CyberRakshak — Phishing ML Classifier Trainer (Google Colab & Local)
==============================================================================
Dataset: PhiUSIIL Phishing URL Dataset (235,795 URLs) / CSV / Synthetic
Target:  Layer 6 XGBoost Classifier (30 Exact Security Features)
Outputs: models/phishing_xgb.json
         models/phishing_feature_columns.joblib

==============================================================================
GOOGLE COLAB QUICK-START:
==============================================================================
To train on 235,000+ URLs in Google Colab:
1. Open https://colab.research.google.com and create a New Notebook.
2. Upload 'PhiUSIIL_Phishing_URL_Dataset.csv' and this script 'train_phishing_model.py'.
3. Run the following in a Colab code cell:
   !pip install xgboost scikit-learn pandas numpy joblib
   !python train_phishing_model.py --csv PhiUSIIL_Phishing_URL_Dataset.csv --cv
4. Download the generated 'phishing_xgb.json' and 'phishing_feature_columns.joblib'.
5. Place them inside your project's 'Backend/models/' directory.
==============================================================================
"""

import os
import sys
import math
import argparse
import joblib
import pandas as pd
import numpy as np
import xgboost as xgb
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split, StratifiedKFold
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    classification_report,
    confusion_matrix,
)

# Detect if running in Google Colab
IN_COLAB = "google.colab" in sys.modules

# ============================================================================
# CONFIGURATION & CONSTANTS
# ============================================================================
DEFAULT_CSV_NAME = "PhiUSIIL_Phishing_URL_Dataset.csv"

# Safe directory resolution for both .py scripts and interactive Colab / Jupyter cells
try:
    SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
except NameError:
    SCRIPT_DIR = os.getcwd()

MODELS_DIR = os.path.join(SCRIPT_DIR, "models")
MODEL_OUTPUT_PATH = os.path.join(MODELS_DIR, "phishing_xgb.json")
FEATURES_OUTPUT_PATH = os.path.join(MODELS_DIR, "phishing_feature_columns.joblib")

# The exact 30 features expected by Layer 6 in CyberRakshak's phishing_engine.py
FEATURE_COLUMNS = [
    "url_length", "dot_count", "hyphen_count", "has_at_symbol", "is_ip_address",
    "domain_entropy", "path_depth", "query_param_count", "has_https",
    "high_risk_tld", "brand_impersonation", "domain_age_days", "whois_privacy",
    "ssl_valid", "cert_age_days", "is_shortener", "has_login_form",
    "has_password_field", "redirect_count", "external_form_actions",
    "js_obfuscation_indicators", "hidden_iframes", "title_brand_mismatch",
    "suspicious_keyword_count", "has_homoglyphs", "is_punycode",
    "non_standard_port", "subdomain_count", "san_count", "dangerous_protocol"
]

HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "online", "site",
    "buzz", "work", "click", "link", "info", "loan", "download", "racing",
    "win", "bid", "stream", "review", "gdn", "men", "trade", "icu", "cam", "rest"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "qr.ae",
    "adf.ly", "v.gd", "lnkd.in", "db.tt", "fb.me", "amzn.to", "youtu.be"
}

KNOWN_BRANDS = [
    "google", "facebook", "amazon", "apple", "microsoft", "paypal",
    "netflix", "instagram", "twitter", "linkedin", "whatsapp", "telegram",
    "dropbox", "github", "stackoverflow", "youtube", "yahoo", "outlook",
    "chase", "wellsfargo", "bankofamerica", "citibank", "hdfc", "icici", "sbi"
]

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "update", "secure",
    "account", "bank", "password", "credential", "confirm", "suspend",
    "paypal", "netflix", "amazon", "apple", "microsoft", "wallet",
    "billing", "invoice", "payment", "refund", "unlock", "alert", "warning"
]


# ============================================================================
# SHANNON ENTROPY HELPER
# ============================================================================
def calculate_shannon_entropy(text):
    """Calculates Shannon entropy of a string."""
    if not isinstance(text, str) or not text:
        return 0.0
    length = len(text)
    counts = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    return float(-sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values()))


# ============================================================================
# PHIUSIIL DATASET LOADER & FEATURE MAPPER (235,000+ SAMPLES)
# ============================================================================
def load_and_map_phiusiil_dataset(csv_path):
    """
    Loads the PhiUSIIL Phishing URL Dataset (235,795 rows) and extracts/maps
    the 30 features required by CyberRakshak's Layer 6 XGBoost engine.
    """
    print(f"\n[*] Loading PhiUSIIL Dataset from '{csv_path}'...")
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"File not found: {csv_path}")

    df = pd.read_csv(csv_path)
    print(f"[+] Raw dataset shape: {df.shape[0]:,} rows, {df.shape[1]} columns")

    col_map = {col.lower().strip(): col for col in df.columns}
    mapped_df = pd.DataFrame(index=df.index)

    url_col = col_map.get("url", None)
    domain_col = col_map.get("domain", None)
    
    urls = df[url_col].astype(str) if url_col else pd.Series([""] * len(df))
    domains = df[domain_col].astype(str) if domain_col else pd.Series([""] * len(df))

    # Feature 1: url_length
    if "urllength" in col_map:
        mapped_df["url_length"] = pd.to_numeric(df[col_map["urllength"]], errors="coerce").fillna(0).astype(int)
    else:
        mapped_df["url_length"] = urls.str.len()

    # Feature 2: dot_count
    mapped_df["dot_count"] = urls.str.count(r"\.").astype(int)

    # Feature 3: hyphen_count
    mapped_df["hyphen_count"] = urls.str.count(r"-").astype(int)

    # Feature 4: has_at_symbol
    mapped_df["has_at_symbol"] = urls.str.contains("@", regex=False).astype(int)

    # Feature 5: is_ip_address
    if "isdomainip" in col_map:
        mapped_df["is_ip_address"] = pd.to_numeric(df[col_map["isdomainip"]], errors="coerce").fillna(0).astype(int)
    else:
        mapped_df["is_ip_address"] = domains.str.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$").astype(int)

    # Feature 6: domain_entropy
    print("[*] Computing domain Shannon entropy...")
    mapped_df["domain_entropy"] = domains.map(calculate_shannon_entropy).round(3)

    # Feature 7: path_depth
    print("[*] Computing URL path depth...")
    def extract_path_depth(u):
        try:
            path = urlparse(u if u.startswith("http") else "http://" + u).path
            return len([p for p in path.split("/") if p])
        except Exception:
            return 0
    mapped_df["path_depth"] = urls.map(extract_path_depth).astype(int)

    # Feature 8: query_param_count
    if "noofqmarkinurl" in col_map and "noofampersandinurl" in col_map:
        q_count = pd.to_numeric(df[col_map["noofqmarkinurl"]], errors="coerce").fillna(0)
        amp_count = pd.to_numeric(df[col_map["noofampersandinurl"]], errors="coerce").fillna(0)
        mapped_df["query_param_count"] = np.where(q_count > 0, amp_count + 1, 0).astype(int)
    else:
        def count_params(u):
            try:
                q = urlparse(u if u.startswith("http") else "http://" + u).query
                return len(q.split("&")) if q else 0
            except Exception:
                return 0
        mapped_df["query_param_count"] = urls.map(count_params).astype(int)

    # Feature 9: has_https
    if "ishttps" in col_map:
        mapped_df["has_https"] = pd.to_numeric(df[col_map["ishttps"]], errors="coerce").fillna(0).astype(int)
    else:
        mapped_df["has_https"] = urls.str.lower().str.startswith("https://").astype(int)

    # Feature 10: high_risk_tld
    if "tld" in col_map:
        tlds = df[col_map["tld"]].astype(str).str.lower().str.replace(".", "", regex=False)
        mapped_df["high_risk_tld"] = tlds.isin(HIGH_RISK_TLDS).astype(int)
    else:
        mapped_df["high_risk_tld"] = 0

    # Feature 11: brand_impersonation
    brand_cols = [col_map[c] for c in ["bank", "paypal", "ebay", "amazon"] if c in col_map]
    if brand_cols:
        mapped_df["brand_impersonation"] = (df[brand_cols].sum(axis=1) > 0).astype(int)
    else:
        lower_domains = domains.str.lower()
        mapped_df["brand_impersonation"] = lower_domains.apply(
            lambda d: int(any(b in d and d != b for b in KNOWN_BRANDS))
        )

    # Feature 12: domain_age_days
    if "domain_age_days" in col_map:
        mapped_df["domain_age_days"] = pd.to_numeric(df[col_map["domain_age_days"]], errors="coerce").fillna(-1).astype(int)
    elif "tldlegitimateprob" in col_map:
        tld_prob = pd.to_numeric(df[col_map["tldlegitimateprob"]], errors="coerce").fillna(0.5)
        mapped_df["domain_age_days"] = (tld_prob * 1500).astype(int)
    else:
        mapped_df["domain_age_days"] = 365

    # Feature 13: whois_privacy
    mapped_df["whois_privacy"] = 0

    # Feature 14: ssl_valid
    mapped_df["ssl_valid"] = mapped_df["has_https"]

    # Feature 15: cert_age_days
    mapped_df["cert_age_days"] = np.where(mapped_df["has_https"] == 1, 90, -1)

    # Feature 16: is_shortener
    mapped_df["is_shortener"] = domains.str.lower().isin(URL_SHORTENERS).astype(int)

    # Feature 17: has_login_form
    if "haspasswordfield" in col_map:
        mapped_df["has_login_form"] = pd.to_numeric(df[col_map["haspasswordfield"]], errors="coerce").fillna(0).astype(int)
    elif "hassubmitbutton" in col_map:
        mapped_df["has_login_form"] = pd.to_numeric(df[col_map["hassubmitbutton"]], errors="coerce").fillna(0).astype(int)
    else:
        mapped_df["has_login_form"] = urls.str.lower().str.contains("login|signin|auth", regex=True).astype(int)

    # Feature 18: has_password_field
    if "haspasswordfield" in col_map:
        mapped_df["has_password_field"] = pd.to_numeric(df[col_map["haspasswordfield"]], errors="coerce").fillna(0).astype(int)
    else:
        mapped_df["has_password_field"] = mapped_df["has_login_form"]

    # Feature 19: redirect_count
    r_cols = [col_map[c] for c in ["noofurlredirect", "noofselfredirect"] if c in col_map]
    if r_cols:
        mapped_df["redirect_count"] = df[r_cols].sum(axis=1).astype(int)
    else:
        mapped_df["redirect_count"] = 0

    # Feature 20: external_form_actions
    if "hasexternalformsubmit" in col_map:
        mapped_df["external_form_actions"] = pd.to_numeric(df[col_map["hasexternalformsubmit"]], errors="coerce").fillna(0).astype(int)
    else:
        mapped_df["external_form_actions"] = 0

    # Feature 21: js_obfuscation_indicators
    if "noofobfuscatedchar" in col_map:
        obf = pd.to_numeric(df[col_map["noofobfuscatedchar"]], errors="coerce").fillna(0)
        mapped_df["js_obfuscation_indicators"] = np.where(obf > 0, 1, 0).astype(int)
    else:
        mapped_df["js_obfuscation_indicators"] = 0

    # Feature 22: hidden_iframes
    if "noofiframe" in col_map:
        mapped_df["hidden_iframes"] = pd.to_numeric(df[col_map["noofiframe"]], errors="coerce").fillna(0).astype(int)
    elif "hashiddenfields" in col_map:
        mapped_df["hidden_iframes"] = pd.to_numeric(df[col_map["hashiddenfields"]], errors="coerce").fillna(0).astype(int)
    else:
        mapped_df["hidden_iframes"] = 0

    # Feature 23: title_brand_mismatch
    if "domaintitlematchscore" in col_map:
        match_score = pd.to_numeric(df[col_map["domaintitlematchscore"]], errors="coerce").fillna(100)
        mapped_df["title_brand_mismatch"] = (match_score < 50).astype(int)
    else:
        mapped_df["title_brand_mismatch"] = 0

    # Feature 24: suspicious_keyword_count
    print("[*] Extracting suspicious security keyword occurrences...")
    lower_urls = urls.str.lower()
    keyword_regex = "|".join(SUSPICIOUS_KEYWORDS)
    mapped_df["suspicious_keyword_count"] = lower_urls.str.count(keyword_regex).astype(int)

    # Feature 25: has_homoglyphs
    mapped_df["has_homoglyphs"] = domains.apply(
        lambda d: int(any(ord(char) > 127 for char in str(d)))
    ).astype(int)

    # Feature 26: is_punycode
    mapped_df["is_punycode"] = domains.str.lower().str.startswith("xn--").astype(int)

    # Feature 27: non_standard_port
    def check_port(u):
        try:
            p = urlparse(u if u.startswith("http") else "http://" + u).port
            return 1 if p and p not in (80, 443) else 0
        except Exception:
            return 0
    mapped_df["non_standard_port"] = urls.map(check_port).astype(int)

    # Feature 28: subdomain_count
    if "noofsubdomain" in col_map:
        mapped_df["subdomain_count"] = pd.to_numeric(df[col_map["noofsubdomain"]], errors="coerce").fillna(0).astype(int)
    else:
        mapped_df["subdomain_count"] = np.maximum(0, domains.str.count(r"\.") - 1).astype(int)

    # Feature 29: san_count
    mapped_df["san_count"] = np.where(mapped_df["has_https"] == 1, 5, 0)

    # Feature 30: dangerous_protocol
    mapped_df["dangerous_protocol"] = urls.str.lower().str.startswith(("data:", "javascript:")).astype(int)

    # ------------------------------------------------------------------------
    # LABEL NORMALIZATION & POLARITY AUTO-DETECTION
    # ------------------------------------------------------------------------
    label_col = None
    for cand in ["label", "result", "class", "target", "status", "is_phishing"]:
        if cand in col_map:
            label_col = col_map[cand]
            break

    if not label_col:
        raise ValueError("Could not find label column (e.g. 'label', 'result', 'status') in CSV.")

    raw_labels = df[label_col]
    if raw_labels.dtype == object or raw_labels.dtype == str:
        labels = raw_labels.astype(str).str.lower().map({
            "phishing": 1, "bad": 1, "malicious": 1, "1": 1, "true": 1,
            "legitimate": 0, "good": 0, "safe": 0, "0": 0, "false": 0, "benign": 0
        }).fillna(0).astype(int)
    else:
        labels = raw_labels.astype(int)

    # In UCI PhiUSIIL dataset: 1 = Legitimate (134,850 rows), 0 = Phishing (100,945 rows).
    # In CyberRakshak: 1 = PHISHING, 0 = SAFE.
    avg_len_1 = mapped_df[labels == 1]["url_length"].mean()
    avg_len_0 = mapped_df[labels == 0]["url_length"].mean()

    ext_action_1 = mapped_df[labels == 1]["external_form_actions"].mean()
    ext_action_0 = mapped_df[labels == 0]["external_form_actions"].mean()

    print(f"[*] Label diagnostics: Class 1 (n={(labels==1).sum():,}, avg_len={avg_len_1:.1f}, ext_actions={ext_action_1:.3f}) | "
          f"Class 0 (n={(labels==0).sum():,}, avg_len={avg_len_0:.1f}, ext_actions={ext_action_0:.3f})")

    if avg_len_0 > avg_len_1 or ext_action_0 > ext_action_1:
        print("[!] Detected UCI PhiUSIIL convention (0 = Phishing, 1 = Legitimate).")
        print("[+] Inverting labels to CyberRakshak standard (1 = Phishing, 0 = Safe)...")
        mapped_df["label"] = (labels == 0).astype(int)
    else:
        print("[+] Standard label convention confirmed (1 = Phishing, 0 = Safe).")
        mapped_df["label"] = labels

    print(f"[+] Feature mapping complete: {len(mapped_df):,} samples ({mapped_df['label'].value_counts().to_dict()})")
    return mapped_df


# ============================================================================
# HIGH-FIDELITY SYNTHETIC DATA GENERATOR (MULTI-ARCHETYPE FALLBACK)
# ============================================================================
def generate_synthetic_phishing_dataset(num_samples=60000, random_seed=42):
    """
    Generates a realistic multi-archetype cyber threat dataset if CSV is not provided.
    """
    print(f"[*] Generating high-fidelity multi-archetype dataset ({num_samples:,} samples)...")
    rng = np.random.default_rng(random_seed)
    
    half_samples = num_samples // 2
    data = []
    labels = []

    phishing_archetypes = [
        "credential_harvester", "dga_entropy", "compromised_site",
        "subdomain_cloud_abuse", "raw_ip_port", "homoglyph_punycode",
        "shortener_redirect", "non_credential_scam", "dangerous_protocol"
    ]
    p_weights = [0.28, 0.16, 0.12, 0.14, 0.08, 0.06, 0.07, 0.07, 0.02]
    p_weights = np.array(p_weights) / sum(p_weights)

    for _ in range(half_samples):
        archetype = rng.choice(phishing_archetypes, p=p_weights)
        
        if archetype == "credential_harvester":
            url_length = int(rng.integers(45, 170))
            dot_count = int(rng.integers(2, 5))
            hyphen_count = int(rng.integers(1, 4))
            has_at = int(rng.choice([0, 1], p=[0.92, 0.08]))
            is_ip = 0
            entropy = float(rng.uniform(2.9, 4.2))
            path_depth = int(rng.integers(1, 5))
            query_params = int(rng.integers(0, 4))
            has_https = int(rng.choice([0, 1], p=[0.25, 0.75]))
            high_risk_tld = int(rng.choice([0, 1], p=[0.50, 0.50]))
            brand_impersonation = 1
            domain_age = int(rng.choice([rng.integers(1, 45), -1, rng.integers(45, 180)], p=[0.75, 0.15, 0.10]))
            whois_privacy = int(rng.choice([0, 1], p=[0.20, 0.80]))
            ssl_valid = has_https
            cert_age = int(rng.integers(1, 20)) if has_https else -1
            is_shortener = 0
            has_login_form = 1
            has_password_field = int(rng.choice([0, 1], p=[0.05, 0.95]))
            redirect_count = int(rng.integers(0, 3))
            ext_form_actions = int(rng.choice([0, 1], p=[0.35, 0.65]))
            js_obfuscation = int(rng.choice([0, 1, 2], p=[0.50, 0.35, 0.15]))
            hidden_iframes = int(rng.choice([0, 1], p=[0.80, 0.20]))
            title_brand_mismatch = int(rng.choice([0, 1], p=[0.20, 0.80]))
            keywords = int(rng.integers(1, 4))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(0, 3))
            san_count = int(rng.integers(1, 5)) if has_https else 0
            dangerous_protocol = 0

        elif archetype == "dga_entropy":
            url_length = int(rng.integers(35, 120))
            dot_count = int(rng.integers(2, 6))
            hyphen_count = int(rng.integers(0, 3))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(4.1, 5.4))
            path_depth = int(rng.integers(0, 4))
            query_params = int(rng.integers(0, 3))
            has_https = int(rng.choice([0, 1], p=[0.50, 0.50]))
            high_risk_tld = int(rng.choice([0, 1], p=[0.20, 0.80]))
            brand_impersonation = int(rng.choice([0, 1], p=[0.70, 0.30]))
            domain_age = int(rng.integers(1, 30))
            whois_privacy = int(rng.choice([0, 1], p=[0.15, 0.85]))
            ssl_valid = has_https
            cert_age = int(rng.integers(1, 15)) if has_https else -1
            is_shortener = 0
            has_login_form = int(rng.choice([0, 1], p=[0.40, 0.60]))
            has_password_field = has_login_form
            redirect_count = int(rng.integers(0, 2))
            ext_form_actions = int(rng.choice([0, 1], p=[0.60, 0.40]))
            js_obfuscation = int(rng.choice([0, 1, 2], p=[0.40, 0.40, 0.20]))
            hidden_iframes = int(rng.choice([0, 1], p=[0.70, 0.30]))
            title_brand_mismatch = int(rng.choice([0, 1], p=[0.40, 0.60]))
            keywords = int(rng.integers(0, 3))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(1, 5))
            san_count = int(rng.integers(1, 4)) if has_https else 0
            dangerous_protocol = 0

        elif archetype == "compromised_site":
            url_length = int(rng.integers(80, 240))
            dot_count = int(rng.integers(1, 4))
            hyphen_count = int(rng.integers(0, 3))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(2.5, 3.8))
            path_depth = int(rng.integers(3, 8))
            query_params = int(rng.integers(0, 4))
            has_https = int(rng.choice([0, 1], p=[0.20, 0.80]))
            high_risk_tld = 0
            brand_impersonation = int(rng.choice([0, 1], p=[0.35, 0.65]))
            domain_age = int(rng.integers(300, 3500))
            whois_privacy = int(rng.choice([0, 1], p=[0.50, 0.50]))
            ssl_valid = has_https
            cert_age = int(rng.integers(30, 300)) if has_https else -1
            is_shortener = 0
            has_login_form = 1
            has_password_field = 1
            redirect_count = int(rng.integers(0, 2))
            ext_form_actions = 1
            js_obfuscation = int(rng.choice([1, 2, 3], p=[0.35, 0.45, 0.20]))
            hidden_iframes = int(rng.choice([0, 1, 2], p=[0.50, 0.35, 0.15]))
            title_brand_mismatch = 1
            keywords = int(rng.integers(1, 5))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(0, 2))
            san_count = int(rng.integers(2, 20)) if has_https else 0
            dangerous_protocol = 0

        elif archetype == "subdomain_cloud_abuse":
            url_length = int(rng.integers(50, 150))
            dot_count = int(rng.integers(3, 7))
            hyphen_count = int(rng.integers(1, 5))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(3.0, 4.2))
            path_depth = int(rng.integers(1, 4))
            query_params = int(rng.integers(0, 3))
            has_https = 1
            high_risk_tld = 0
            brand_impersonation = 1
            domain_age = int(rng.integers(500, 4000))
            whois_privacy = 1
            ssl_valid = 1
            cert_age = int(rng.integers(30, 365))
            is_shortener = 0
            has_login_form = 1
            has_password_field = 1
            redirect_count = int(rng.integers(0, 2))
            ext_form_actions = int(rng.choice([0, 1], p=[0.35, 0.65]))
            js_obfuscation = int(rng.choice([0, 1, 2], p=[0.60, 0.30, 0.10]))
            hidden_iframes = 0
            title_brand_mismatch = 1
            keywords = int(rng.integers(1, 4))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(2, 5))
            san_count = int(rng.integers(10, 80))
            dangerous_protocol = 0

        elif archetype == "raw_ip_port":
            url_length = int(rng.integers(25, 90))
            dot_count = int(rng.integers(3, 5))
            hyphen_count = 0
            has_at = int(rng.choice([0, 1], p=[0.85, 0.15]))
            is_ip = 1
            entropy = float(rng.uniform(2.0, 3.2))
            path_depth = int(rng.integers(1, 4))
            query_params = int(rng.integers(0, 3))
            has_https = int(rng.choice([0, 1], p=[0.80, 0.20]))
            high_risk_tld = 0
            brand_impersonation = int(rng.choice([0, 1], p=[0.60, 0.40]))
            domain_age = -1
            whois_privacy = 0
            ssl_valid = 0 if not has_https else int(rng.choice([0, 1], p=[0.70, 0.30]))
            cert_age = -1 if not has_https else int(rng.integers(1, 30))
            is_shortener = 0
            has_login_form = 1
            has_password_field = 1
            redirect_count = int(rng.integers(0, 3))
            ext_form_actions = int(rng.choice([0, 1], p=[0.40, 0.60]))
            js_obfuscation = int(rng.choice([0, 1, 2], p=[0.50, 0.35, 0.15]))
            hidden_iframes = int(rng.choice([0, 1], p=[0.75, 0.25]))
            title_brand_mismatch = 1
            keywords = int(rng.integers(1, 4))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 1
            subdomain_count = 0
            san_count = 0
            dangerous_protocol = 0

        elif archetype == "homoglyph_punycode":
            url_length = int(rng.integers(30, 100))
            dot_count = int(rng.integers(1, 3))
            hyphen_count = int(rng.integers(1, 3))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(3.0, 4.5))
            path_depth = int(rng.integers(0, 3))
            query_params = int(rng.integers(0, 2))
            has_https = int(rng.choice([0, 1], p=[0.30, 0.70]))
            high_risk_tld = int(rng.choice([0, 1], p=[0.70, 0.30]))
            brand_impersonation = 1
            domain_age = int(rng.integers(1, 60))
            whois_privacy = 1
            ssl_valid = has_https
            cert_age = int(rng.integers(1, 20)) if has_https else -1
            is_shortener = 0
            has_login_form = 1
            has_password_field = 1
            redirect_count = int(rng.integers(0, 2))
            ext_form_actions = int(rng.choice([0, 1], p=[0.40, 0.60]))
            js_obfuscation = int(rng.choice([0, 1], p=[0.70, 0.30]))
            hidden_iframes = 0
            title_brand_mismatch = 1
            keywords = int(rng.integers(1, 3))
            is_puny = int(rng.choice([0, 1], p=[0.40, 0.60]))
            homoglyphs = 1 if not is_puny else int(rng.choice([0, 1], p=[0.50, 0.50]))
            punycode = is_puny
            non_standard_port = 0
            subdomain_count = int(rng.integers(0, 2))
            san_count = int(rng.integers(1, 4)) if has_https else 0
            dangerous_protocol = 0

        elif archetype == "shortener_redirect":
            url_length = int(rng.integers(20, 60))
            dot_count = int(rng.integers(1, 2))
            hyphen_count = 0
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(2.5, 3.5))
            path_depth = 1
            query_params = int(rng.integers(0, 2))
            has_https = 1
            high_risk_tld = 0
            brand_impersonation = 0
            domain_age = int(rng.integers(500, 3000))
            whois_privacy = 1
            ssl_valid = 1
            cert_age = int(rng.integers(30, 200))
            is_shortener = 1
            has_login_form = 1
            has_password_field = 1
            redirect_count = int(rng.integers(2, 5))
            ext_form_actions = int(rng.choice([0, 1], p=[0.40, 0.60]))
            js_obfuscation = int(rng.choice([0, 1], p=[0.60, 0.40]))
            hidden_iframes = int(rng.choice([0, 1], p=[0.80, 0.20]))
            title_brand_mismatch = int(rng.choice([0, 1], p=[0.35, 0.65]))
            keywords = int(rng.integers(0, 3))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = 0
            san_count = int(rng.integers(2, 10))
            dangerous_protocol = 0

        elif archetype == "non_credential_scam":
            url_length = int(rng.integers(50, 180))
            dot_count = int(rng.integers(2, 5))
            hyphen_count = int(rng.integers(1, 4))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(3.8, 5.0))
            path_depth = int(rng.integers(1, 4))
            query_params = int(rng.integers(1, 6))
            has_https = int(rng.choice([0, 1], p=[0.40, 0.60]))
            high_risk_tld = int(rng.choice([0, 1], p=[0.30, 0.70]))
            brand_impersonation = int(rng.choice([0, 1], p=[0.50, 0.50]))
            domain_age = int(rng.integers(1, 45))
            whois_privacy = 1
            ssl_valid = has_https
            cert_age = int(rng.integers(1, 15)) if has_https else -1
            is_shortener = 0
            has_login_form = 0
            has_password_field = 0
            redirect_count = int(rng.integers(1, 4))
            ext_form_actions = 0
            js_obfuscation = int(rng.choice([1, 2, 3], p=[0.30, 0.50, 0.20]))
            hidden_iframes = int(rng.choice([0, 1, 2], p=[0.40, 0.40, 0.20]))
            title_brand_mismatch = int(rng.choice([0, 1], p=[0.40, 0.60]))
            keywords = int(rng.integers(2, 6))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(1, 4))
            san_count = int(rng.integers(1, 3)) if has_https else 0
            dangerous_protocol = 0

        else:  # dangerous_protocol
            url_length = int(rng.integers(50, 300))
            dot_count = 0
            hyphen_count = 0
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(4.0, 5.2))
            path_depth = 0
            query_params = 0
            has_https = 0
            high_risk_tld = 0
            brand_impersonation = 0
            domain_age = -1
            whois_privacy = 0
            ssl_valid = 0
            cert_age = -1
            is_shortener = 0
            has_login_form = 1
            has_password_field = 1
            redirect_count = 0
            ext_form_actions = 1
            js_obfuscation = 2
            hidden_iframes = 1
            title_brand_mismatch = 0
            keywords = 1
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = 0
            san_count = 0
            dangerous_protocol = 1

        row = [
            url_length, dot_count, hyphen_count, has_at, is_ip,
            entropy, path_depth, query_params, has_https,
            high_risk_tld, brand_impersonation, domain_age, whois_privacy,
            ssl_valid, cert_age, is_shortener, has_login_form,
            has_password_field, redirect_count, ext_form_actions,
            js_obfuscation, hidden_iframes, title_brand_mismatch,
            keywords, homoglyphs, punycode,
            non_standard_port, subdomain_count, san_count, dangerous_protocol
        ]
        data.append(row)
        labels.append(1)

    legit_archetypes = [
        "global_tech_auth_portal", "ecommerce_news_portal", "saas_modern_spa",
        "smb_blog_personal", "legit_shortener", "content_media_hub"
    ]
    l_weights = [0.28, 0.24, 0.20, 0.16, 0.05, 0.07]
    l_weights = np.array(l_weights) / sum(l_weights)

    for _ in range(num_samples - half_samples):
        archetype = rng.choice(legit_archetypes, p=l_weights)

        if archetype == "global_tech_auth_portal":
            url_length = int(rng.integers(25, 140))
            dot_count = int(rng.integers(1, 3))
            hyphen_count = int(rng.integers(0, 2))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(1.8, 3.2))
            path_depth = int(rng.integers(0, 4))
            query_params = int(rng.integers(0, 5))
            has_https = 1
            high_risk_tld = 0
            brand_impersonation = 0
            domain_age = int(rng.integers(2000, 11000))
            whois_privacy = int(rng.choice([0, 1], p=[0.60, 0.40]))
            ssl_valid = 1
            cert_age = int(rng.integers(60, 365))
            is_shortener = 0
            has_login_form = 1
            has_password_field = 1
            redirect_count = int(rng.integers(0, 2))
            ext_form_actions = 0
            js_obfuscation = 0
            hidden_iframes = 0
            title_brand_mismatch = 0
            keywords = int(rng.integers(0, 2))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(0, 3))
            san_count = int(rng.integers(10, 150))
            dangerous_protocol = 0

        elif archetype == "ecommerce_news_portal":
            url_length = int(rng.integers(70, 280))
            dot_count = int(rng.integers(1, 3))
            hyphen_count = int(rng.integers(0, 6))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(2.2, 3.5))
            path_depth = int(rng.integers(2, 7))
            query_params = int(rng.integers(1, 8))
            has_https = 1
            high_risk_tld = 0
            brand_impersonation = 0
            domain_age = int(rng.integers(1000, 9000))
            whois_privacy = int(rng.choice([0, 1], p=[0.70, 0.30]))
            ssl_valid = 1
            cert_age = int(rng.integers(45, 365))
            is_shortener = 0
            has_login_form = int(rng.choice([0, 1], p=[0.85, 0.15]))
            has_password_field = has_login_form
            redirect_count = int(rng.integers(0, 2))
            ext_form_actions = 0
            js_obfuscation = 0
            hidden_iframes = 0
            title_brand_mismatch = 0
            keywords = int(rng.integers(0, 2))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(0, 2))
            san_count = int(rng.integers(5, 60))
            dangerous_protocol = 0

        elif archetype == "saas_modern_spa":
            url_length = int(rng.integers(30, 140))
            dot_count = int(rng.integers(2, 4))
            hyphen_count = int(rng.integers(0, 2))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(2.0, 3.4))
            path_depth = int(rng.integers(1, 5))
            query_params = int(rng.integers(0, 4))
            has_https = 1
            high_risk_tld = 0
            brand_impersonation = 0
            domain_age = int(rng.integers(800, 6000))
            whois_privacy = int(rng.choice([0, 1], p=[0.50, 0.50]))
            ssl_valid = 1
            cert_age = int(rng.integers(30, 300))
            is_shortener = 0
            has_login_form = int(rng.choice([0, 1], p=[0.70, 0.30]))
            has_password_field = has_login_form
            redirect_count = int(rng.integers(0, 2))
            ext_form_actions = 0
            js_obfuscation = 0
            hidden_iframes = 0
            title_brand_mismatch = 0
            keywords = int(rng.integers(0, 2))
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(1, 3))
            san_count = int(rng.integers(5, 40))
            dangerous_protocol = 0

        elif archetype == "smb_blog_personal":
            url_length = int(rng.integers(25, 90))
            dot_count = int(rng.integers(1, 3))
            hyphen_count = int(rng.integers(0, 2))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(2.0, 3.6))
            path_depth = int(rng.integers(0, 4))
            query_params = int(rng.integers(0, 2))
            has_https = int(rng.choice([0, 1], p=[0.05, 0.95]))
            high_risk_tld = int(rng.choice([0, 1], p=[0.95, 0.05]))
            brand_impersonation = 0
            domain_age = int(rng.choice([rng.integers(60, 2500), -1], p=[0.90, 0.10]))
            whois_privacy = int(rng.choice([0, 1], p=[0.30, 0.70]))
            ssl_valid = has_https
            cert_age = int(rng.integers(10, 90)) if has_https else -1
            is_shortener = 0
            has_login_form = 0
            has_password_field = 0
            redirect_count = int(rng.integers(0, 2))
            ext_form_actions = 0
            js_obfuscation = 0
            hidden_iframes = 0
            title_brand_mismatch = 0
            keywords = 0
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(0, 2))
            san_count = int(rng.integers(1, 10)) if has_https else 0
            dangerous_protocol = 0

        elif archetype == "legit_shortener":
            url_length = int(rng.integers(18, 35))
            dot_count = 1
            hyphen_count = 0
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(2.5, 3.5))
            path_depth = 1
            query_params = 0
            has_https = 1
            high_risk_tld = 0
            brand_impersonation = 0
            domain_age = int(rng.integers(2000, 6000))
            whois_privacy = 1
            ssl_valid = 1
            cert_age = int(rng.integers(60, 365))
            is_shortener = 1
            has_login_form = 0
            has_password_field = 0
            redirect_count = 1
            ext_form_actions = 0
            js_obfuscation = 0
            hidden_iframes = 0
            title_brand_mismatch = 0
            keywords = 0
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = 0
            san_count = int(rng.integers(5, 30))
            dangerous_protocol = 0

        else:  # content_media_hub
            url_length = int(rng.integers(40, 160))
            dot_count = int(rng.integers(1, 3))
            hyphen_count = int(rng.integers(0, 4))
            has_at = 0
            is_ip = 0
            entropy = float(rng.uniform(2.2, 3.6))
            path_depth = int(rng.integers(1, 5))
            query_params = int(rng.integers(0, 5))
            has_https = 1
            high_risk_tld = 0
            brand_impersonation = 0
            domain_age = int(rng.integers(500, 5000))
            whois_privacy = int(rng.choice([0, 1], p=[0.40, 0.60]))
            ssl_valid = 1
            cert_age = int(rng.integers(30, 365))
            is_shortener = 0
            has_login_form = 0
            has_password_field = 0
            redirect_count = int(rng.integers(0, 2))
            ext_form_actions = 0
            js_obfuscation = 0
            hidden_iframes = 0
            title_brand_mismatch = 0
            keywords = 0
            homoglyphs = 0
            punycode = 0
            non_standard_port = 0
            subdomain_count = int(rng.integers(0, 2))
            san_count = int(rng.integers(2, 25))
            dangerous_protocol = 0

        row = [
            url_length, dot_count, hyphen_count, has_at, is_ip,
            entropy, path_depth, query_params, has_https,
            high_risk_tld, brand_impersonation, domain_age, whois_privacy,
            ssl_valid, cert_age, is_shortener, has_login_form,
            has_password_field, redirect_count, ext_form_actions,
            js_obfuscation, hidden_iframes, title_brand_mismatch,
            keywords, homoglyphs, punycode,
            non_standard_port, subdomain_count, san_count, dangerous_protocol
        ]
        data.append(row)
        labels.append(0)

    df = pd.DataFrame(data, columns=FEATURE_COLUMNS)
    df["label"] = labels
    return df.sample(frac=1.0, random_state=random_seed).reset_index(drop=True)


# ============================================================================
# MODEL TRAINING & CROSS-VALIDATION
# ============================================================================
def train_xgboost_classifier(X_train, y_train, X_val, y_val):
    """
    Trains an enterprise-grade XGBoost classifier with histogram acceleration,
    L1/L2 regularization, and logloss calibration.
    """
    print("\n" + "=" * 60)
    print("           TRAINING XGBOOST CLASSIFIER (LAYER 6)")
    print("=" * 60)

    neg_count = (y_train == 0).sum()
    pos_count = (y_train == 1).sum()
    pos_weight = float(neg_count / max(pos_count, 1))

    print(f"[*] Training Samples:   {len(X_train):,} (Safe: {neg_count:,}, Phishing: {pos_count:,})")
    print(f"[*] Validation Samples: {len(X_val):,}")
    print(f"[*] Scale Pos Weight:   {pos_weight:.4f}")

    model = xgb.XGBClassifier(
        n_estimators=300,
        learning_rate=0.08,
        max_depth=6,
        min_child_weight=2,
        subsample=0.85,
        colsample_bytree=0.85,
        gamma=0.1,
        reg_alpha=0.1,
        reg_lambda=1.0,
        scale_pos_weight=pos_weight,
        eval_metric=["logloss", "auc"],
        random_state=42,
        tree_method="hist",
        n_jobs=-1
    )

    model.fit(
        X_train,
        y_train,
        eval_set=[(X_train, y_train), (X_val, y_val)],
        verbose=50
    )
    return model


def run_cross_validation(X, y, n_splits=5):
    """Runs 5-Fold Stratified Cross Validation to ensure generalized accuracy."""
    print(f"\n[*] Running {n_splits}-Fold Stratified Cross Validation...")
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)
    
    cv_accs, cv_aucs, cv_f1s = [], [], []

    for fold, (train_idx, val_idx) in enumerate(skf.split(X, y), start=1):
        X_tr, y_tr = X.iloc[train_idx], y.iloc[train_idx]
        X_va, y_va = X.iloc[val_idx], y.iloc[val_idx]

        clf = xgb.XGBClassifier(
            n_estimators=150,
            learning_rate=0.08,
            max_depth=6,
            subsample=0.85,
            colsample_bytree=0.85,
            eval_metric="logloss",
            random_state=42 + fold,
            tree_method="hist",
            n_jobs=-1
        )
        clf.fit(X_tr, y_tr)
        
        preds = clf.predict(X_va)
        probas = clf.predict_proba(X_va)[:, 1]
        
        acc = accuracy_score(y_va, preds)
        auc = roc_auc_score(y_va, probas)
        f1 = f1_score(y_va, preds)
        
        cv_accs.append(acc)
        cv_aucs.append(auc)
        cv_f1s.append(f1)
        print(f"  -> Fold {fold}: Accuracy={acc*100:.2f}%, ROC-AUC={auc:.4f}, F1={f1:.4f}")

    print(f"\n[+] Mean CV Accuracy: {np.mean(cv_accs)*100:.2f}% (+/- {np.std(cv_accs)*100:.2f}%)")
    print(f"[+] Mean CV ROC-AUC:  {np.mean(cv_aucs):.4f}")
    print(f"[+] Mean CV F1-Score: {np.mean(cv_f1s):.4f}")


# ============================================================================
# EVALUATION & SAVING
# ============================================================================
def evaluate_model_performance(model, X_test, y_test):
    """Computes comprehensive evaluation metrics on hold-out test set."""
    print("\n" + "=" * 60)
    print("           MODEL EVALUATION ON TEST SET (15%)")
    print("=" * 60)

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_prob)
    
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0

    print(f"Accuracy:                  {acc * 100:.2f}%")
    print(f"Precision:                 {prec * 100:.2f}%")
    print(f"Recall:                    {rec * 100:.2f}%")
    print(f"F1-Score:                  {f1 * 100:.2f}%")
    print(f"ROC-AUC:                   {auc:.4f}")
    print(f"False Positive Rate (FPR): {fpr * 100:.2f}% (Safe misclassified as Phishing)")
    print(f"False Negative Rate (FNR): {fnr * 100:.2f}% (Phishing misclassified as Safe)")

    print("\nConfusion Matrix:")
    print(f"  [[ TN (Safe):     {tn:7d} | FP: {fp:7d} ]")
    print(f"   [ FN:            {fn:7d} | TP (Phish): {tp:7d} ]]")

    print("\nDetailed Classification Report:")
    print(classification_report(y_test, y_pred, target_names=["Safe (0)", "Phishing (1)"]))

    booster = model.get_booster()
    importance = booster.get_score(importance_type="gain")
    sorted_imp = sorted(importance.items(), key=lambda x: x[1], reverse=True)
    
    print("\nTop 10 Most Influential Features (Gain):")
    for rank, (feat, gain) in enumerate(sorted_imp[:10], start=1):
        print(f"  {rank:2d}. {feat:<28} (Gain: {gain:.2f})")


def save_and_export_artifacts(model):
    """Saves model files and triggers download if running in Google Colab."""
    os.makedirs(MODELS_DIR, exist_ok=True)
    
    print(f"\n[*] Saving XGBoost booster to {MODEL_OUTPUT_PATH}...")
    model.save_model(MODEL_OUTPUT_PATH)
    
    print(f"[*] Saving feature columns list to {FEATURES_OUTPUT_PATH}...")
    joblib.dump(FEATURE_COLUMNS, FEATURES_OUTPUT_PATH)

    # Verification
    test_booster = xgb.Booster()
    test_booster.load_model(MODEL_OUTPUT_PATH)
    test_cols = joblib.load(FEATURES_OUTPUT_PATH)
    print(f"[+] Verification: Reloaded booster with {len(test_cols)} features successfully.")

    if IN_COLAB:
        try:
            from google.colab import files
            print("\n[*] Detected Google Colab environment. Triggering automatic download...")
            files.download(MODEL_OUTPUT_PATH)
            files.download(FEATURES_OUTPUT_PATH)
        except Exception as e:
            print(f"[!] Note: Automatic download in Colab skipped ({e}). You can download from the left files panel.")


def run_sanity_threat_tests(model):
    """Executes validation test vectors for known threat and benign archetypes."""
    print("\n" + "=" * 60)
    print("           LAYER 6 SANITY INFERENCE TESTS")
    print("=" * 60)

    test_cases = [
        {
            "name": "Legitimate Tech Portal (Google Accounts / GitHub)",
            "features": [
                42, 2, 0, 0, 0, 2.5, 2, 2, 1, 0, 0, 8500, 0, 1, 180, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 45, 0
            ],
            "expected": 0
        },
        {
            "name": "Standard Personal Blog / Small Business",
            "features": [
                35, 2, 0, 0, 0, 2.8, 1, 0, 1, 0, 0, 450, 1, 1, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0
            ],
            "expected": 0
        },
        {
            "name": "Credential Harvester (PayPal Lookalike + Young Domain + Ext Action)",
            "features": [
                95, 3, 2, 0, 0, 3.8, 3, 2, 1, 1, 1, 12, 1, 1, 5, 0, 1, 1, 2, 1, 1, 0, 1, 3, 0, 0, 0, 2, 1, 0
            ],
            "expected": 1
        },
        {
            "name": "DGA High-Entropy Malicious Domain (.xyz + Free TLD)",
            "features": [
                68, 4, 1, 0, 0, 4.8, 2, 1, 0, 1, 0, 4, 1, 0, -1, 0, 1, 1, 1, 1, 2, 1, 1, 2, 0, 0, 0, 3, 0, 0
            ],
            "expected": 1
        },
        {
            "name": "Compromised Site with Obfuscated Phish Kit on Deep Path",
            "features": [
                160, 2, 1, 0, 0, 3.1, 6, 2, 1, 0, 1, 2200, 1, 1, 120, 0, 1, 1, 1, 1, 3, 2, 1, 3, 0, 0, 0, 1, 8, 0
            ],
            "expected": 1
        },
        {
            "name": "Direct IP Address with Non-Standard Port",
            "features": [
                48, 4, 0, 0, 1, 2.8, 2, 1, 0, 0, 1, -1, 0, 0, -1, 0, 1, 1, 1, 1, 1, 0, 1, 2, 0, 0, 1, 0, 0, 0
            ],
            "expected": 1
        }
    ]

    for tc in test_cases:
        feat_df = pd.DataFrame([tc["features"]], columns=FEATURE_COLUMNS)
        prob = model.predict_proba(feat_df)[0, 1]
        score = round(prob * 100, 2)
        verdict = "PHISHING (1)" if prob >= 0.5 else "SAFE (0)"
        status = "PASSED" if (prob >= 0.5 and tc["expected"] == 1) or (prob < 0.5 and tc["expected"] == 0) else "FAILED"
        print(f"[{status}] {tc['name']}")
        print(f"   -> ML Phishing Score: {score}% | Verdict: {verdict} (Expected: {'PHISHING' if tc['expected'] == 1 else 'SAFE'})\n")


# ============================================================================
# MAIN ENTRYPOINT
# ============================================================================
def main(csv=None, cv=False, samples=60000, seed=42):
    parser = argparse.ArgumentParser(description="CyberRakshak Phishing ML Classifier Trainer")
    parser.add_argument("--csv", type=str, default=DEFAULT_CSV_NAME, help=f"Path to dataset CSV (default: {DEFAULT_CSV_NAME})")
    parser.add_argument("--cv", action="store_true", help="Run 5-Fold Stratified Cross Validation")
    parser.add_argument("--samples", type=int, default=60000, help="Synthetic samples if CSV not present (default: 60,000)")
    parser.add_argument("--seed", type=int, default=42, help="Random seed (default: 42)")
    
    # Use parse_known_args to prevent crashes from interactive Jupyter / Colab kernel parameters
    args, _ = parser.parse_known_args()
    
    # Allow programmatic overrides when called directly in Python
    if csv is not None:
        args.csv = csv
    if cv:
        args.cv = cv
    if samples != 60000:
        args.samples = samples
    if seed != 42:
        args.seed = seed

    print("=" * 70)
    print("   CyberRakshak Phishing ML Classifier Training Pipeline")
    print("   Engine: XGBoost Layer 6 (30 Exact Security Features)")
    print("=" * 70)

    # 1. Check for CSV or fallback
    csv_file = args.csv
    if not os.path.exists(csv_file):
        alt_paths = [
            DEFAULT_CSV_NAME,
            os.path.join("/content", DEFAULT_CSV_NAME),
            os.path.join("/content/drive/MyDrive", DEFAULT_CSV_NAME),
            os.path.join("..", DEFAULT_CSV_NAME),
            os.path.join(MODELS_DIR, DEFAULT_CSV_NAME),
            os.path.join(SCRIPT_DIR, DEFAULT_CSV_NAME)
        ]
        for p in alt_paths:
            if os.path.exists(p):
                csv_file = p
                break

    if os.path.exists(csv_file):
        df = load_and_map_phiusiil_dataset(csv_file)
    else:
        print(f"[!] Notice: '{args.csv}' not found locally.")
        print(f"[*] Generating {args.samples:,} multi-archetype samples for training...")
        df = generate_synthetic_phishing_dataset(num_samples=args.samples, random_seed=args.seed)

    X = df[FEATURE_COLUMNS]
    y = df["label"]
    print(f"[+] Total Dataset: {len(df):,} samples | Features: {len(FEATURE_COLUMNS)}")

    # 2. Stratified Cross Validation
    if args.cv:
        run_cross_validation(X, y, n_splits=5)

    # 3. Train-Val-Test Split (70% Train, 15% Validation, 15% Test)
    X_train_full, X_test, y_train_full, y_test = train_test_split(
        X, y, test_size=0.15, stratify=y, random_state=args.seed
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train_full, y_train_full, test_size=0.1765, stratify=y_train_full, random_state=args.seed
    )

    # 4. Train Model
    model = train_xgboost_classifier(X_train, y_train, X_val, y_val)

    # 5. Evaluate on Hold-out Test Set
    evaluate_model_performance(model, X_test, y_test)

    # 6. Save Model Artifacts
    save_and_export_artifacts(model)

    # 7. Run Sanity Tests
    run_sanity_threat_tests(model)

    print("=" * 70)
    print("[SUCCESS] Layer 6 Phishing Model trained, validated, and saved successfully!")
    print(f"   Model:    {MODEL_OUTPUT_PATH}")
    print(f"   Features: {FEATURES_OUTPUT_PATH}")
    print("=" * 70)


if __name__ == "__main__":
    main()
