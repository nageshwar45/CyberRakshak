"""
Brain 3: Universal Framework Extractor (LLM Threat Intelligence)
================================================================
Role: Cybershield "Universal Framework Extractor" -- automatically detects how an
Android app was built (Java/Kotlin, React Native, or Flutter) and extracts the
deepest reachable "core logic" from that framework, then feeds everything to a
local Ollama LLM (gemma4:12b) for a professional malware-analysis readout.

Extraction pipeline (runs for EVERY app):
  Universal Anchors
    1. AndroidManifest.xml  -> via apktool (d -s) or pure zipfile fallback
    2. Hardcoded URLs        -> regex scan of the raw .apk binary (top 20)

  Framework Detection + Specific Extraction
    PATH A (React Native)  -> assets/index.android.bundle exists
        Read first 3,000 chars of the JS bundle as text.
    PATH B (Flutter)       -> libapp.so exists (usually lib/arm64-v8a/)
        Cannot decompile Dart; scrape continuous ASCII strings (b'[ -~]{5,}')
        from the .so binary and return the first 1,500 chars.
    PATH C (Java/Kotlin)   -> fallback (neither A nor B present)
        Run `jadx -d <temp_dir> <apk>` to decompile, read MainActivity.java
        (first 3,000 chars) + res/values/strings.xml.

Every step fails gracefully: if a tool is missing or a file cannot be read, we
simply skip it and let the LLM work with whatever we DID capture. All temp
directories are destroyed with shutil.rmtree in the finally block.

Dependencies:
- Ollama running gemma4:12b -> http://localhost:11434
    - apktool.jar (optional; zipfile fallback used if absent)
    - jadx (optional; only needed for PATH C Java/Kotlin decompilation)
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

# Ensure UTF-8 output encoding on Windows consoles to prevent charmap encoding crashes
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

def print(*args, **kwargs):
    """Overridden print to safely output Unicode/emojis on Windows consoles without crashing."""
    try:
        sys.stdout.write(" ".join(str(a) for a in args) + kwargs.get("end", "\n"))
        sys.stdout.flush()
    except (UnicodeEncodeError, Exception):
        safe_str = " ".join(str(a).encode("ascii", errors="replace").decode("ascii") for a in args)
        sys.stdout.write(safe_str + kwargs.get("end", "\n"))
        sys.stdout.flush()

import requests

# Androguard fallback (already a project dependency, used by Brain 1 & 2)
from androguard.core.apk import APK

# lxml ships with androguard -- used to serialize the manifest XML Element
from lxml import etree

# ==========================================
# 1. PATH SETUP & CONFIGURATION
# ==========================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Apktool: searched in these locations (first match wins)
APKTOOL_CANDIDATES = [
    os.path.join(BASE_DIR, "apktool.jar"),           # Backend/apktool.jar
    os.path.join(BASE_DIR, "tools", "apktool.jar"),  # Backend/tools/apktool.jar
    os.path.join(BASE_DIR, "apktool", "apktool.jar"),# Backend/apktool/apktool.jar
    os.path.join(os.getcwd(), "apktool.jar"),        # current working dir
    "apktool",                                        # apktool CLI on system PATH
]

# jadx: searched in local directories and system PATH
JADX_CANDIDATES = [
    os.path.join(BASE_DIR, "jadx", "bin", "jadx.bat"),
    os.path.join(BASE_DIR, "jadx", "bin", "jadx"),
    os.path.join(BASE_DIR, "tools", "jadx", "bin", "jadx.bat"),
    os.path.join(BASE_DIR, "tools", "jadx", "bin", "jadx"),
    os.path.join(BASE_DIR, "jadx.bat"),
    "jadx.bat",
    "jadx",
]


# The team's Ollama instance serves gemma4:12b on 127.0.0.1:11434.
OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"
OLLAMA_GENERATE_URL = "http://127.0.0.1:11434/api/generate"
OLLAMA_CHAT_URL = "http://127.0.0.1:11434/api/chat"
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "deepseek-coder:6.7b")

# --- Timeout configuration -------------------------------------------------
# CPU-only inference is SLOW (~260-500 ms/token). Ollama's built-in GIN HTTP
# handler has a ~60 s non-streaming timeout that kills requests. STREAMING mode
# solves this because the server sends chunks continuously, keeping the HTTP
# connection alive. We set a generous Python-side read timeout.
OLLAMA_CONNECT_TIMEOUT = 15      # seconds to establish connection
OLLAMA_READ_TIMEOUT = 600        # 10 minutes: generous for CPU prompt eval + generation

# --- Dynamic context configuration -----------------------------------------
NUM_CTX = 4096                    # Context window size in tokens (expanded to avoid truncation)
NUM_PREDICT = 1024                 # Max tokens to generate (5-point summary)
MAX_PROMPT_CHARS = 12000      # hard safety cap on the WHOLE prompt sent to Ollama

# --- Extraction size limits ------------------------------------------------
MAX_URLS = 10                 # keep a unique list of the first 10 URLs
MAX_BUNDLE_CHARS = 2000
MAX_FLUTTER_STRINGS = 1200
MAX_JAVA_CHARS = 2000


# --- Regexes ---------------------------------------------------------------
URL_RE = re.compile(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+')
# DOTALL lets `[^>]*` span newlines in case the XML is pretty-printed across lines
PERMISSION_RE = re.compile(r'<uses-permission[^>]*android:name="([^"]+)"', re.DOTALL)
SERVICE_RE = re.compile(r'<service\b[^>]*?android:name="([^"]+)"', re.DOTALL)
USES_FEATURE_RE = re.compile(r'<uses-feature[^>]*android:name="([^"]+)"', re.DOTALL)
# Continuous run of printable ASCII (space through tilde) of length >= 5
ASCII_STRING_RE = re.compile(rb'[ -~]{5,}')

# --- UI Extraction Regexes --------------------------------------------------
ACTIVITY_RE = re.compile(r'<activity\b([^>]*?)/?>', re.DOTALL)
ACTIVITY_LABEL_RE = re.compile(r'android:label="([^"]+)"')
ACTIVITY_NAME_RE = re.compile(r'android:name="([^"]+)"')
LAUNCHER_RE = re.compile(r'android\.intent\.category\.LAUNCHER', re.DOTALL)
# Layout XML: buttons, text views, edit texts
BUTTON_TEXT_RE = re.compile(r'<(?:Button|ImageButton|FloatingActionButton)[^>]*?android:text="([^"]+)"', re.DOTALL)
TEXTVIEW_TEXT_RE = re.compile(r'<TextView[^>]*?android:text="([^"]+)"', re.DOTALL)
HINT_RE = re.compile(r'android:hint="([^"]+)"', re.DOTALL)
CONTENT_DESC_RE = re.compile(r'android:contentDescription="([^"]+)"', re.DOTALL)
# React Native patterns
RN_SCREEN_RE = re.compile(r'(?:Screen|name)[=:]\s*["\']([A-Z][a-zA-Z0-9_ ]{2,30})["\']')
RN_BUTTON_RE = re.compile(r'(?:title|label|buttonText|text)[=:]\s*["\']([A-Za-z][A-Za-z0-9 ]{2,25})["\']')
RN_NAV_RE = re.compile(r'create(?:Stack|BottomTab|Drawer|MaterialTopTab)Navigator')
# Flutter route/widget patterns
FLUTTER_ROUTE_RE = re.compile(r'[\/]([a-z_]{2,20})')


# ==========================================
# 2. GENERAL HELPERS
# ==========================================
def read_text_file(file_path, max_chars=None):
    """
    Safely reads a UTF-8 text file. Returns "" (empty string) if the file does
    not exist or cannot be read, so missing files never crash the scan.
    Optionally truncates to the first `max_chars` characters.
    """
    try:
        if not os.path.exists(file_path):
            return ""
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
        if max_chars and len(text) > max_chars:
            return text[:max_chars]
        return text
    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not read {file_path}: {e}")
        return ""


def unique(items):
    """Deduplicate a list while preserving first-seen order."""
    return list(dict.fromkeys(items))


def find_apktool():
    """Locate apktool.jar / apktool CLI. Returns path or None if not found."""
    for candidate in APKTOOL_CANDIDATES:
        if candidate == "apktool":
            found = shutil.which("apktool")
            if found:
                return found
        elif os.path.isfile(candidate):
            return candidate
    return None


# ==========================================
# 3. UNIVERSAL ANCHORS (for ALL apps)
# ==========================================
def extract_manifest_data(manifest_text):
    """
    Extracts the REQUESTED PERMISSIONS and registered SERVICES from the raw
    AndroidManifest.xml text. Returns a short human-readable summary string,
    or "" if the manifest is missing / contains neither.
    """
    if not manifest_text:
        return ""

    permissions = unique(PERMISSION_RE.findall(manifest_text))
    if not permissions:
        permissions = unique(
            re.findall(r'android:name="(android\.permission\.[^"]+)"', manifest_text)
        )

    services = unique(SERVICE_RE.findall(manifest_text))

    lines = []
    if permissions:
        lines.append("Permissions: " + ", ".join(permissions))
    if services:
        lines.append("Services: " + ", ".join(services))

    return "\n".join(lines)


# Maximum bytes to read from any single file inside the APK for URL scanning.
# 10 MB cap prevents loading huge DEX/SO files entirely into memory.
URL_SCAN_FILE_CAP = 10 * 1024 * 1024


def extract_urls(apk_path):
    """
    Intelligently scans code & configuration files inside the APK zip
    instead of loading massive binary media files into memory.
    Each file is capped at URL_SCAN_FILE_CAP (10 MB) to avoid choking on
    enormous DEX files in 200 MB+ APKs.
    Returns a unique list capped at MAX_URLS (15).
    """
    urls = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for info in zf.infolist():
                if len(urls) >= 15:
                    break
                # Scan code and configuration files only
                if any(info.filename.lower().endswith(ext) for ext in (".dex", ".xml", ".js", ".json", ".properties", ".html", ".bundle", ".so", ".txt", ".smali")):
                    # Skip files larger than 10 MB to avoid memory bloat on huge APKs
                    if info.file_size > URL_SCAN_FILE_CAP:
                        print(f"[Brain 3] ⏩ Skipping {info.filename} ({info.file_size // (1024*1024)}MB) for URL scan (>{URL_SCAN_FILE_CAP // (1024*1024)}MB cap).")
                        continue
                    try:
                        raw_bytes = zf.read(info.filename)
                        blob_text = raw_bytes.decode("utf-8", errors="ignore")
                        for url in URL_RE.findall(blob_text):
                            if url not in urls:
                                urls.append(url)
                            if len(urls) >= 15:
                                break
                    except Exception:
                        continue
        print(f"[Brain 3] ✅ URLs: {len(urls)} unique found in APK code artifacts.")
    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not scan APK zip for URLs: {e}")
    return urls


# ==========================================
# 3.5 DEEP CONTEXT EXTRACTION (Phase 1)
# ==========================================

# --- SDK → Feature Mapping (for DEX fingerprinting) ---
SDK_FEATURE_MAP = {
    "com/google/mlkit": "Google ML Kit (Image/Text Recognition)",
    "org/tensorflow/lite": "TensorFlow Lite (On-Device ML)",
    "com/google/firebase/ml": "Firebase ML (Cloud/On-Device ML)",
    "com/google/firebase/firestore": "Cloud Firestore (Real-time Database)",
    "com/google/firebase/auth": "Firebase Authentication",
    "com/google/firebase/messaging": "Firebase Cloud Messaging (Push Notifications)",
    "com/google/firebase/storage": "Firebase Cloud Storage",
    "com/google/firebase/database": "Firebase Realtime Database",
    "com/razorpay": "Razorpay (Indian Payments)",
    "com/stripe": "Stripe (International Payments)",
    "com/paytm": "Paytm Payments",
    "com/phonepe": "PhonePe Payments",
    "com/google/android/gms/maps": "Google Maps",
    "com/mapbox": "Mapbox Maps",
    "io/agora": "Agora (Real-time Video/Voice Calls)",
    "com/twilio": "Twilio (SMS/Calling)",
    "com/squareup/retrofit2": "Retrofit (REST API Client)",
    "com/github/bumptech/glide": "Glide (Image Loading)",
    "com/squareup/picasso": "Picasso (Image Loading)",
    "com/google/zxing": "ZXing (QR/Barcode Scanner)",
    "com/journeyapps/barcodescanner": "Barcode Scanner",
    "io/socket": "Socket.IO (Real-time Communication)",
    "com/onesignal": "OneSignal (Push Notifications)",
    "com/google/android/exoplayer": "ExoPlayer (Advanced Media Player)",
    "com/google/android/gms/ads": "Google AdMob (Advertisements)",
    "com/facebook/ads": "Facebook Ads",
    "com/unity3d": "Unity 3D (Game Engine)",
    "org/opencv": "OpenCV (Computer Vision)",
    "com/google/ar": "Google ARCore (Augmented Reality)",
    "com/spotify": "Spotify Integration",
    "com/google/android/gms/location": "Google Location Services",
    "com/google/android/gms/auth": "Google Sign-In",
    "com/facebook/login": "Facebook Login",
    "io/realm": "Realm Database",
    "com/squareup/okhttp3": "OkHttp (Network Client)",
    "com/google/gson": "Gson (JSON Parser)",
    "com/airbnb/lottie": "Lottie (Animations)",
}

# --- Flutter Package → Feature Mapping (for NOTICES parsing) ---
FLUTTER_PACKAGE_MAP = {
    "tflite_flutter": "TensorFlow Lite (On-Device ML)",
    "tflite": "TensorFlow Lite (On-Device ML)",
    "camera": "Camera Access",
    "image_picker": "Image Picker (Gallery/Camera)",
    "geolocator": "GPS Location Tracking",
    "location": "GPS Location",
    "google_ml_kit": "Google ML Kit",
    "google_mlkit_text_recognition": "Text Recognition (OCR)",
    "google_mlkit_face_detection": "Face Detection",
    "google_mlkit_image_labeling": "Image Labeling",
    "google_mlkit_barcode_scanning": "Barcode/QR Scanning",
    "firebase_core": "Firebase SDK",
    "firebase_auth": "Firebase Authentication",
    "cloud_firestore": "Cloud Firestore Database",
    "firebase_storage": "Firebase Cloud Storage",
    "firebase_messaging": "Firebase Push Notifications",
    "http": "HTTP REST API Client",
    "dio": "Dio HTTP Client",
    "sqflite": "SQLite Local Database",
    "shared_preferences": "Local Key-Value Storage",
    "flutter_local_notifications": "Local Notifications",
    "charts_flutter": "Data Charts/Visualization",
    "fl_chart": "Advanced Charting",
    "webview_flutter": "WebView (In-App Browser)",
    "url_launcher": "URL Launcher (Open Links)",
    "share_plus": "Share Content",
    "image_cropper": "Image Cropper",
    "permission_handler": "Permission Handler",
    "path_provider": "File System Access",
    "video_player": "Video Player",
    "audioplayers": "Audio Player",
    "flutter_map": "Map Widget",
    "google_maps_flutter": "Google Maps",
    "connectivity_plus": "Network Connectivity Check",
    "pdf": "PDF Generation",
    "printing": "Print Support",
    "qr_code_scanner": "QR Code Scanner",
    "barcode_scan": "Barcode Scanner",
    "flutter_bluetooth_serial": "Bluetooth Communication",
    "flutter_nfc_reader": "NFC Reader",
    "local_auth": "Biometric Authentication",
    "encrypt": "Data Encryption",
    "crypto": "Cryptography",
    "in_app_purchase": "In-App Purchases",
    "razorpay_flutter": "Razorpay Payments",
    "stripe_payment": "Stripe Payments",
    "weather": "Weather Data",
    "sensors_plus": "Device Sensors (Accelerometer, Gyroscope)",
    "speech_to_text": "Speech Recognition",
    "flutter_tts": "Text-to-Speech",
    "plant_disease_detection": "Plant Disease Detection",
}


def extract_flutter_notices(apk_path):
    """
    Extracts and parses the Flutter NOTICES.Z or NOTICES file from the APK.
    This file contains license text for EVERY Dart package used by the app,
    making it the single most powerful source for understanding a Flutter app's features.

    Returns a dict:
      {
        "raw_packages": ["camera", "tflite_flutter", "firebase_auth", ...],
        "features": ["Camera Access", "TensorFlow Lite (On-Device ML)", ...]
      }
    """
    packages = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            notices_content = ""

            # Try NOTICES.Z first (compressed, newer Flutter versions)
            for fname in zf.namelist():
                if fname.endswith("NOTICES.Z"):
                    try:
                        import zlib
                        raw = zf.read(fname)
                        notices_content = zlib.decompress(raw).decode("utf-8", errors="ignore")
                    except Exception:
                        pass
                    break
                elif fname.endswith("NOTICES") and "flutter_assets" in fname:
                    try:
                        notices_content = zf.read(fname).decode("utf-8", errors="ignore")
                    except Exception:
                        pass
                    break

            if not notices_content:
                return {"raw_packages": [], "features": []}

            # Parse package names from NOTICES content
            # Format varies but package names appear after separator lines (---) or as headers
            seen = set()
            for line in notices_content.split("\n"):
                line = line.strip()
                # Skip empty lines, separator lines, and license text
                if not line or line.startswith("=") or line.startswith("-") or len(line) > 80:
                    continue
                # Package names are typically short identifiers (no spaces, lowercase)
                if re.match(r'^[a-z][a-z0-9_]{2,40}$', line):
                    if line not in seen:
                        seen.add(line)
                        packages.append(line)

            # Also try to find "name:" fields in the content
            for match in re.finditer(r'name:\s*([a-z][a-z0-9_]{2,40})', notices_content):
                pkg = match.group(1)
                if pkg not in seen:
                    seen.add(pkg)
                    packages.append(pkg)

    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not parse Flutter NOTICES: {e}")

    # Map packages to features
    features = []
    for pkg in packages:
        if pkg in FLUTTER_PACKAGE_MAP:
            features.append(FLUTTER_PACKAGE_MAP[pkg])

    # Filter out Flutter internals
    flutter_internals = {"flutter", "flutter_test", "flutter_driver", "flutter_web_plugins",
                         "sky_engine", "typed_data", "vector_math", "collection", "meta",
                         "async", "characters", "material_color_utilities", "lints",
                         "flutter_lints", "test", "matcher", "stack_trace", "source_span",
                         "term_glyph", "path", "string_scanner", "boolean_selector"}
    packages = [p for p in packages if p not in flutter_internals]

    print(f"[Brain 3] 📦 Flutter NOTICES: {len(packages)} packages, {len(features)} feature-mapped")
    return {"raw_packages": packages, "features": unique(features)}


def extract_ml_models_and_labels(apk_path):
    """
    Scans the APK for ML model files (.tflite, .pt, .onnx, .pb) and
    classification label files (labels.txt, classes.txt).

    Returns a dict:
      {
        "models": [{"name": "plant_disease.tflite", "size_kb": 4200}, ...],
        "labels": ["healthy", "bacterial_blight", "brown_spot", ...],
        "data_files": ["crop_database.json", "diseases.json", ...]
      }
    """
    models = []
    labels = []
    data_files = []

    ml_extensions = (".tflite", ".pt", ".onnx", ".pb", ".mlmodel", ".caffemodel")
    label_names = ("labels.txt", "classes.txt", "label_map.txt", "classnames.txt",
                   "label.txt", "class_labels.txt")
    data_extensions = (".json", ".csv", ".sqlite", ".db", ".geojson")

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for info in zf.infolist():
                fname_lower = info.filename.lower()
                basename = os.path.basename(info.filename)

                # ML model files
                if any(fname_lower.endswith(ext) for ext in ml_extensions):
                    models.append({
                        "name": basename,
                        "path": info.filename,
                        "size_kb": round(info.file_size / 1024, 1),
                    })

                # Label files (classification labels)
                elif basename.lower() in label_names:
                    try:
                        raw = zf.read(info.filename).decode("utf-8", errors="ignore")
                        # Parse labels (one per line or comma-separated)
                        for line in raw.strip().split("\n"):
                            label = line.strip().strip(",").strip()
                            if label and len(label) < 60 and label not in labels:
                                labels.append(label)
                    except Exception:
                        pass

                # Domain-specific data files in assets (skip Android resource JSONs)
                elif any(fname_lower.endswith(ext) for ext in data_extensions):
                    # Only count files in assets/ or data/ directories, not in res/
                    if ("assets/" in info.filename or "data/" in info.filename) \
                            and "flutter_assets/packages/" not in info.filename \
                            and info.file_size > 100:  # skip tiny files
                        data_files.append(basename)

    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not scan APK for ML models: {e}")

    labels = labels[:30]  # cap
    data_files = unique(data_files)[:15]

    if models:
        print(f"[Brain 3] 🤖 ML Models found: {[m['name'] for m in models]}")
    if labels:
        print(f"[Brain 3] 🏷️ Classification labels: {labels[:10]}...")
    if data_files:
        print(f"[Brain 3] 📊 Data files: {data_files}")

    return {"models": models, "labels": labels, "data_files": data_files}


def fingerprint_sdks(apk_path):
    """
    Scans DEX bytecode for known third-party SDK package prefixes.
    Each match maps to a confirmed feature/integration.

    Returns a list of feature strings: ["Google Maps", "Firebase Auth", ...]
    """
    detected = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            dex_blob = b""
            for name in zf.namelist():
                if name.endswith(".dex"):
                    try:
                        dex_blob += zf.read(name)
                    except Exception:
                        continue
                    # Cap at 30MB to avoid memory issues
                    if len(dex_blob) > 30 * 1024 * 1024:
                        break

            if dex_blob:
                dex_text = dex_blob.decode("utf-8", errors="ignore")
                for sdk_prefix, feature_name in SDK_FEATURE_MAP.items():
                    # Convert Java package style (com/google) to check
                    if sdk_prefix in dex_text:
                        detected.append(feature_name)

    except Exception as e:
        print(f"[Brain 3] ⚠️ SDK fingerprinting failed: {e}")

    detected = unique(detected)
    if detected:
        print(f"[Brain 3] 🔍 SDK Fingerprint: {len(detected)} integrations -> {detected}")
    return detected


def extract_manifest_metadata(manifest_text):
    """
    Extracts <meta-data>, <provider>, <receiver>, and deep link info from the manifest.
    These reveal specific SDK integrations and app features.

    Returns a dict:
      {
        "meta_data": {"com.google.firebase.ml.vision.DEPENDENCIES": "..."},
        "providers": ["androidx.core.content.FileProvider", ...],
        "receivers": ["com.google.firebase.iid.FirebaseInstanceIdReceiver", ...],
        "deep_links": ["farmassist://scan", ...]
      }
    """
    result = {"meta_data": {}, "providers": [], "receivers": [], "deep_links": []}
    if not manifest_text:
        return result

    # Meta-data tags
    for m in re.finditer(r'<meta-data[^>]*android:name="([^"]+)"[^>]*android:value="([^"]*)"', manifest_text, re.DOTALL):
        key, val = m.group(1), m.group(2)
        # Skip common boilerplate keys
        if not any(skip in key.lower() for skip in ["com.android.vending", "com.android.dynamic"]):
            result["meta_data"][key] = val

    # ContentProviders
    for m in re.finditer(r'<provider[^>]*android:name="([^"]+)"', manifest_text, re.DOTALL):
        name = m.group(1).rsplit(".", 1)[-1]  # short name
        if name not in result["providers"]:
            result["providers"].append(name)

    # BroadcastReceivers
    for m in re.finditer(r'<receiver[^>]*android:name="([^"]+)"', manifest_text, re.DOTALL):
        name = m.group(1).rsplit(".", 1)[-1]
        if name not in result["receivers"]:
            result["receivers"].append(name)

    # Deep links (intent-filter data schemes)
    for m in re.finditer(r'<data[^>]*android:scheme="([^"]+)"', manifest_text, re.DOTALL):
        scheme = m.group(1)
        if scheme not in ("http", "https") and scheme not in result["deep_links"]:
            result["deep_links"].append(scheme)

    total = len(result["meta_data"]) + len(result["providers"]) + len(result["receivers"]) + len(result["deep_links"])
    if total:
        print(f"[Brain 3] 📋 Manifest metadata: {len(result['meta_data'])} meta-data, "
              f"{len(result['providers'])} providers, {len(result['receivers'])} receivers, "
              f"{len(result['deep_links'])} deep links")
    return result


def extract_navigation_graph(apktool_output_dir):
    """
    Parses res/navigation/*.xml files to extract the complete app screen map.
    This is the single most powerful source for Java/Kotlin app structure.

    Returns a list of screen dicts: [{"id": "homeFragment", "label": "Home"}, ...]
    """
    screens = []
    nav_dir = os.path.join(apktool_output_dir, "res", "navigation")
    if not os.path.isdir(nav_dir):
        return screens

    for nav_file in os.listdir(nav_dir):
        if not nav_file.endswith(".xml"):
            continue
        content = read_text_file(os.path.join(nav_dir, nav_file))
        if not content:
            continue

        # Extract fragment/activity declarations with labels
        for m in re.finditer(
            r'<(?:fragment|activity)[^>]*android:id="@\+id/([^"]+)"[^>]*android:label="([^"]*)"',
            content, re.DOTALL
        ):
            frag_id, label = m.group(1), m.group(2)
            # Resolve @string/ references
            if label.startswith("@string/"):
                label = label.replace("@string/", "").replace("_", " ").title()
            screens.append({"id": frag_id, "label": label})

        # Also try without label but with id
        for m in re.finditer(
            r'<(?:fragment|activity)[^>]*android:id="@\+id/([^"]+)"',
            content, re.DOTALL
        ):
            frag_id = m.group(1)
            if not any(s["id"] == frag_id for s in screens):
                # Convert ID to readable label: homeFragment -> Home
                label = frag_id.replace("Fragment", "").replace("fragment", "")
                label = re.sub(r'([A-Z])', r' \1', label).strip().title()
                screens.append({"id": frag_id, "label": label})

    if screens:
        print(f"[Brain 3] 🗺️ Navigation graph: {len(screens)} screens -> {[s['label'] for s in screens]}")
    return screens


def extract_menu_items(apktool_output_dir):
    """
    Parses res/menu/*.xml files to extract menu item titles.
    Bottom navigation and toolbar menus directly reveal app features.

    Returns a list of menu item titles: ["Scan Leaf", "Weather", "My Crops", ...]
    """
    items = []
    menu_dir = os.path.join(apktool_output_dir, "res", "menu")
    if not os.path.isdir(menu_dir):
        return items

    for menu_file in os.listdir(menu_dir):
        if not menu_file.endswith(".xml"):
            continue
        content = read_text_file(os.path.join(menu_dir, menu_file))
        if not content:
            continue

        for m in re.finditer(r'android:title="([^"]+)"', content):
            title = m.group(1)
            if title.startswith("@string/"):
                title = title.replace("@string/", "").replace("_", " ").title()
            if title and title not in items:
                items.append(title)

    if items:
        print(f"[Brain 3] 📱 Menu items: {items}")
    return items


def extract_arrays_xml(apktool_output_dir):
    """
    Parses res/values/arrays.xml for string arrays that reveal domain-specific data
    (e.g., crop types, disease names, categories).

    Returns a dict: {"crop_types": ["Rice", "Wheat", ...], "disease_names": [...]}
    """
    arrays = {}
    arrays_path = os.path.join(apktool_output_dir, "res", "values", "arrays.xml")
    content = read_text_file(arrays_path)
    if not content:
        return arrays

    for m in re.finditer(
        r'<string-array\s+name="([^"]+)"[^>]*>(.*?)</string-array>',
        content, re.DOTALL
    ):
        array_name = m.group(1)
        items_text = m.group(2)
        items = re.findall(r'<item>([^<]+)</item>', items_text)
        if items and len(items) <= 50:  # skip very large arrays
            arrays[array_name] = items

    if arrays:
        print(f"[Brain 3] 📊 String arrays: {list(arrays.keys())}")
    return arrays


def extract_rn_native_modules(apk_path):
    """
    Lists native .so library filenames from a React Native APK.
    Each .so name maps to a native module feature.

    Returns a list: ["libreact_native_camera.so", "libtensorflowlite_jni.so", ...]
    """
    modules = []
    # Skip these common/internal .so files
    skip_libs = {"libfbjni.so", "libjsc.so", "libreactnativejni.so", "libhermes.so",
                 "libhermes-executor.so", "libturbomodulejsijni.so", "libfb.so",
                 "libc++_shared.so", "libglog.so", "libglog_init.so", "libfolly_runtime.so",
                 "libhermes_executor.so", "libjsi.so", "libflutter.so", "libapp.so"}
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".so") and "arm64" in name:
                    basename = os.path.basename(name)
                    if basename not in skip_libs and basename not in modules:
                        modules.append(basename)
    except Exception:
        pass

    if modules:
        print(f"[Brain 3] 📦 Native modules (.so): {modules}")
    return modules


# APKs larger than this skip apktool entirely (Androguard is instant for manifests)
APKTOOL_SIZE_SKIP_MB = 150


def extract_manifest_apktool(apk_path, output_dir):
    """
    PRIMARY manifest extraction. Runs:
        java -jar apktool.jar d -f -s <apk_path> -o <temp_output_dir>
    The `-s` flag keeps only resources/XML and SKIPS the heavy smali/Java code.

    For APKs > APKTOOL_SIZE_SKIP_MB (150 MB), apktool is skipped entirely
    because it takes 3-5+ minutes on large files. Androguard fallback is instant.

    Returns the AndroidManifest.xml text, or "" on any failure.
    """
    # Fast path: skip apktool entirely for very large APKs
    apk_size_mb = os.path.getsize(apk_path) / (1024 * 1024)
    if apk_size_mb > APKTOOL_SIZE_SKIP_MB:
        print(f"[Brain 3] ⏩ APK is {apk_size_mb:.0f}MB (>{APKTOOL_SIZE_SKIP_MB}MB). Skipping apktool -> using Androguard (instant).")
        return ""

    apktool_path = find_apktool()
    if not apktool_path:
        print("[Brain 3] apktool.jar not found -> using zipfile/Androguard fallback.")
        return ""

    # Dynamic timeout: base 60s + 0.5s per MB (e.g. 100MB -> 110s, 140MB -> 130s)
    apktool_timeout = max(60, int(60 + apk_size_mb * 0.5))

    if apktool_path.endswith(".jar"):
        cmd = ["java", "-jar", apktool_path, "d", "-f", "-s", "--no-assets", apk_path, "-o", output_dir]
    else:
        cmd = [apktool_path, "d", "-f", "-s", "--no-assets", apk_path, "-o", output_dir]
    print(f"[Brain 3] Running Apktool ({apk_size_mb:.0f}MB APK, timeout={apktool_timeout}s): {' '.join(cmd)}")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=apktool_timeout)
        if result.returncode != 0:
            print(f"[Brain 3] ⚠️ Apktool finished with return code {result.returncode}. Checking manifest output...")
    except subprocess.TimeoutExpired:
        print(f"[Brain 3] ⚠️ Apktool timed out after {apktool_timeout}s. Falling back to partial output...")
    except FileNotFoundError:
        print("[Brain 3] ❌ Java not found. Please install a Java JRE to run Apktool.")
        return ""
    except Exception as e:
        print(f"[Brain 3] ❌ Apktool failed: {e}")

    manifest_path = os.path.join(output_dir, "AndroidManifest.xml")
    if not os.path.exists(manifest_path):
        print("[Brain 3] ⚠️ AndroidManifest.xml not produced by apktool.")
        return ""

    manifest_text = read_text_file(manifest_path)
    print(f"[Brain 3] ✅ Apktool extracted manifest ({len(manifest_text)} chars)")
    return manifest_text


def extract_manifest_androguard(apk_path):
    """
    FALLBACK: Use Androguard to decode AndroidManifest.xml directly from the APK
    binary when apktool.jar is unavailable.
    """
    try:
        apk_obj = APK(apk_path)
        manifest_element = apk_obj.get_android_manifest_xml()
        if manifest_element is None:
            print("[Brain 3] ⚠️ Androguard returned no manifest element.")
            return ""

        xml_text = etree.tostring(manifest_element, encoding="unicode", pretty_print=True)
        if not xml_text or not xml_text.strip():
            print("[Brain 3] ⚠️ Androguard serialized an empty manifest.")
            return ""

        print(f"[Brain 3] ✅ Androguard decoded AndroidManifest.xml ({len(xml_text)} chars)")
        return xml_text
    except Exception as e:
        print(f"[Brain 3] ❌ Androguard manifest extraction failed: {e}")
        return ""


def load_manifest(apk_path, apktool_output_dir):
    """
    Universal Anchor #1: returns the AndroidManifest.xml text.
    Tries Apktool first, then falls back to Androguard.
    """
    manifest_text = extract_manifest_apktool(apk_path, apktool_output_dir)
    if not manifest_text:
        manifest_text = extract_manifest_androguard(apk_path)
    return manifest_text


# ==========================================
# 4. FRAMEWORK DETECTION & SPECIFIC EXTRACTION
# ==========================================
def is_react_native(apk_path, apktool_output_dir):
    """PATH A: React Native if assets/index.android.bundle exists in the APK."""
    # Check the apktool output dir first (if it was produced)
    bundle_candidates = [
        os.path.join(apktool_output_dir, "assets", "index.android.bundle"),
    ]
    for candidate in bundle_candidates:
        if os.path.isfile(candidate):
            return True
    # Fallback: check the APK zip directly (works even without apktool)
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            return "assets/index.android.bundle" in zf.namelist()
    except Exception:
        return False


def extract_react_native(apk_path):
    """
    PATH A: Deep Context React Native Extraction.
    1. Reads package.json / app.json for exact app name and metadata.
    2. Reads assets/index.android.bundle and uses regex to extract literal
       strings and JSON objects while ignoring React/Babel boilerplate.
    """
    bundle_strings = ""
    app_json = ""
    package_json = ""
    
    rn_noise = {
        "__d", "require", "module", "exports", "Object.defineProperty",
        "React", "useState", "useEffect", "Component", "var ", "let ", "const ",
        "function", "return", "throw", "Error"
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for fname in zf.namelist():
                if fname.endswith("app.json"):
                    try:
                        app_json = zf.read(fname).decode("utf-8", errors="ignore")
                    except Exception:
                        pass
                elif fname.endswith("package.json"):
                    try:
                        package_json = zf.read(fname).decode("utf-8", errors="ignore")
                    except Exception:
                        pass

            if "assets/index.android.bundle" in zf.namelist():
                raw = zf.read("assets/index.android.bundle")
                text = raw.decode("utf-8", errors="replace")
                
                # Extract literal strings like "Something here"
                scraped = []
                for m in re.finditer(r'"([^"\\]*(\\.[^"\\]*)*)"', text):
                    s = m.group(1).strip()
                    if len(s) >= 4 and not any(noise in s for noise in rn_noise):
                        scraped.append(s)
                
                # Deduplicate and format
                scraped = unique(scraped)
                bundle_strings = "\n".join(scraped)

        final_context = []
        if app_json:
            final_context.append(f"// --- app.json ---\n{app_json[:500]}")
        if package_json:
            final_context.append(f"// --- package.json ---\n{package_json[:500]}")
        if bundle_strings:
            final_context.append(f"// --- index.android.bundle (Filtered Strings) ---\n{bundle_strings[:MAX_BUNDLE_CHARS]}")

        combined = "\n\n".join(final_context)
        print(f"[Brain 3] ✅ React Native deep context extracted ({len(combined)} chars).")
        return combined

    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not scrape React Native deep context: {e}")
        return ""


def is_flutter_apk(apk_path):
    """PATH B: Flutter if libapp.so exists anywhere in the APK."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            return any(n.endswith("libapp.so") for n in zf.namelist())
    except Exception:
        return False


def extract_flutter(apk_path):
    """
    PATH B: Deep Context Flutter Extraction.
    1. Scrape libapp.so and aggressively filter out Dart/Flutter engine noise
       so only high-entropy, developer-written strings remain.
    2. Extract AssetManifest.json or pubspec.yaml for explicit domain clues
       (e.g., 'assets/leaf_model.tflite').
    """
    strings_text = ""
    asset_manifest = ""
    pubspec = ""
    
    # Noise filter words for Flutter
    flutter_noise = {
        "dart:", "package:flutter", "package:vector_math", "package:collection",
        "Render", "Widget", "Element", "Semantics", "Cupertino", "Material",
        "Animation", "Sliver", "Binding", "Scroll", "Layout", "TextSpan",
        "Pointer", "Gesture", "BoxConstraints", "EdgeInsets", ".dart"
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            # 1. Look for Asset Manifest (contains explicit paths to images/models)
            for fname in zf.namelist():
                if fname.endswith("AssetManifest.json"):
                    try:
                        asset_manifest = zf.read(fname).decode("utf-8", errors="ignore")
                    except Exception:
                        pass
                elif fname.endswith("pubspec.yaml"):
                    try:
                        pubspec = zf.read(fname).decode("utf-8", errors="ignore")
                    except Exception:
                        pass

            # 2. Scrape libapp.so
            so_entry = next((n for n in zf.namelist() if n.endswith("libapp.so")), None)
            if so_entry:
                raw = zf.read(so_entry)
                scraped = []
                for m in ASCII_STRING_RE.finditer(raw):
                    s = m.group().decode("utf-8", errors="replace").strip()
                    # Apply aggressive noise filter
                    if len(s) >= 4 and not any(noise in s for noise in flutter_noise):
                        scraped.append(s)
                
                strings_text = "\n".join(scraped)

        # Combine high-value context
        final_context = []
        if pubspec:
            final_context.append(f"// --- pubspec.yaml ---\n{pubspec[:500]}")
        if asset_manifest:
            final_context.append(f"// --- AssetManifest.json ---\n{asset_manifest[:1000]}")
        if strings_text:
            final_context.append(f"// --- libapp.so (Filtered Strings) ---\n{strings_text[:MAX_FLUTTER_STRINGS]}")

        combined = "\n\n".join(final_context)
        print(f"[Brain 3] ✅ Flutter deep context extracted ({len(combined)} chars).")
        return combined

    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not scrape Flutter deep context: {e}")
        return ""


def find_jadx():
    """Locate the jadx executable. Returns path or None if not found."""
    for candidate in JADX_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
        found = shutil.which(candidate)
        if found:
            return found
    return None


def find_main_activity(jadx_dir):
    """
    Recursively searches the JADX output for MainActivity.java,
    or falls back to any primary .java source file found.
    Returns its path, or None if not found.
    """
    fallback_java = None
    excluded_dirs = {"android", "androidx", "google", "kotlin", "kotlinx", "com/google", "com/android", "io/flutter", "com/facebook"}
    for root, _dirs, files in os.walk(jadx_dir):
        rel_path = os.path.relpath(root, jadx_dir).replace("\\", "/").lower()
        if any(exc in rel_path for exc in excluded_dirs):
            continue
        for fname in files:
            if fname.lower() == "mainactivity.java":
                return os.path.join(root, fname)
            elif fname.endswith(".java") and not fname.startswith("R.") and not fname.startswith("BuildConfig") and not fallback_java:
                fallback_java = os.path.join(root, fname)
    return fallback_java


def collect_app_java_code(jadx_dir, max_chars=MAX_JAVA_CHARS):
    """
    Collects code snippets from application .java files in jadx_dir,
    skipping generic third-party framework/library packages.
    """
    main_activity = find_main_activity(jadx_dir)
    collected = []
    if main_activity and os.path.exists(main_activity):
        main_text = read_text_file(main_activity, max_chars)
        if main_text:
            collected.append(f"// --- {os.path.basename(main_activity)} ---\n" + main_text)

    excluded_dirs = {"android", "androidx", "google", "kotlin", "kotlinx", "com/google", "com/android", "io/flutter", "com/facebook"}
    total_len = sum(len(c) for c in collected)

    for root, _dirs, files in os.walk(jadx_dir):
        if total_len >= max_chars:
            break
        rel_path = os.path.relpath(root, jadx_dir).replace("\\", "/").lower()
        if any(exc in rel_path for exc in excluded_dirs):
            continue
        for fname in files:
            if total_len >= max_chars:
                break
            if not fname.endswith(".java") or fname.startswith("R.") or fname.startswith("BuildConfig"):
                continue
            fpath = os.path.join(root, fname)
            if fpath == main_activity:
                continue
            code_text = read_text_file(fpath, max_chars - total_len)
            if code_text and code_text.strip():
                snippet = f"// --- {fname} ---\n" + code_text
                collected.append(snippet)
                total_len += len(snippet)

    return "\n\n".join(collected).strip()


# APKs larger than this skip JADX entirely (Tier 1 DEX scrape is instant and sufficient)
JADX_SIZE_SKIP_MB = 100


def extract_java(apk_path, jadx_dir):
    """
    PATH C: Java/Kotlin. Two-tier extraction:
      Tier 1 (fast): Scrape readable strings directly from classes.dex binary.
                     This always works and takes <2 seconds even for 271MB APKs.
      Tier 2 (deep): Run JADX with aggressive skip flags and a short timeout.
                     If JADX finishes in time, its decompiled Java replaces Tier 1.
                     SKIPPED entirely for APKs > JADX_SIZE_SKIP_MB (100MB) since
                     JADX takes 3-10+ minutes on large files.
    """
    apk_size_mb = os.path.getsize(apk_path) / (1024 * 1024)

    # ---- TIER 1: Fast DEX string scrape (always succeeds, <2s) ----
    dex_strings = ""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            dex_entries = [n for n in zf.namelist() if n.endswith(".dex")]
            chunks = []
            
            # Aggressive noise filter for Java/Kotlin DEX bytecode
            java_noise = (
                "Landroid/", "Landroidx/", "Ljava/", "Lkotlin/", "Lkotlinx/",
                "Lcom/google/", "Lcom/android/", "Lio/flutter/", "Lcom/facebook/",
                "[L", "()V", "(I)V", "(L", "Z)", "I)", "L)"
            )

            for dex_name in dex_entries[:3]:  # scan up to 3 DEX files
                raw = zf.read(dex_name)
                # Scrape human-readable ASCII strings (5+ chars) from DEX binary
                for m in ASCII_STRING_RE.finditer(raw):
                    s = m.group().decode("utf-8", errors="replace").strip()
                    if len(s) >= 5 and not s.startswith(java_noise):
                        chunks.append(s)
                
                if sum(len(c) for c in chunks) > MAX_JAVA_CHARS:
                    break
            
            chunks = unique(chunks)
            dex_strings = "\n".join(chunks)[:MAX_JAVA_CHARS]
            if dex_strings:
                print(f"[Brain 3] ✅ Tier 1: DEX string scrape extracted {len(dex_strings)} chars (filtered).")
    except Exception as e:
        print(f"[Brain 3] ⚠️ Tier 1 DEX scrape failed: {e}")

    # ---- TIER 2: JADX decompilation (best effort, dynamic timeout) ----
    # Skip JADX entirely for very large APKs — Tier 1 is sufficient for LLM context
    if apk_size_mb > JADX_SIZE_SKIP_MB:
        print(f"[Brain 3] ⏩ APK is {apk_size_mb:.0f}MB (>{JADX_SIZE_SKIP_MB}MB). Skipping JADX -> using Tier 1 DEX strings only.")
        return {"java_code": dex_strings} if dex_strings else {}

    jadx_path = find_jadx()
    if not jadx_path:
        print("[Brain 3] ⚠️ jadx not found. Using Tier 1 DEX strings only.")
        return {"java_code": dex_strings} if dex_strings else {}

    # Dynamic timeout: base 45s + 0.5s per MB (e.g. 50MB -> 70s, 90MB -> 90s)
    jadx_timeout = max(45, int(45 + apk_size_mb * 0.5))

    # --no-res: skip resource XML decompilation (biggest time sink)
    # --no-debug-info: skip debug metadata
    # --no-imports: skip import statements in output
    # --decompilation-mode simple: fast single-pass decompilation
    # --threads-count 4: parallelize
    cmd = [jadx_path, "--no-res", "--no-debug-info", "--no-imports",
           "--decompilation-mode", "simple",
           "--threads-count", "4", "-d", jadx_dir, apk_path]
    print(f"[Brain 3] Running JADX (Tier 2, {apk_size_mb:.0f}MB APK, timeout={jadx_timeout}s): {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=jadx_timeout)
        if result.returncode != 0:
            print(f"[Brain 3] ⚠️ JADX exited with code {result.returncode}. Checking partial output...")
    except subprocess.TimeoutExpired:
        print(f"[Brain 3] ⚠️ JADX timed out after {jadx_timeout}s. Using whatever was decompiled so far...")
    except Exception as e:
        print(f"[Brain 3] ❌ JADX error: {e}")

    extracted = {}

    code = collect_app_java_code(jadx_dir, MAX_JAVA_CHARS)
    if code:
        extracted["java_code"] = code
        print(f"[Brain 3] ✅ Tier 2: JADX extracted {len(code)} chars of decompiled Java.")
    elif dex_strings:
        # JADX produced nothing usable, fall back to Tier 1
        extracted["java_code"] = dex_strings
        print(f"[Brain 3] ⚠️ JADX produced no Java. Falling back to Tier 1 DEX strings ({len(dex_strings)} chars).")
    else:
        print("[Brain 3] ⚠️ No application code extracted from either tier.")



    strings_path = os.path.join(jadx_dir, "resources", "res", "values", "strings.xml")
    if not os.path.exists(strings_path):
        # JADX sometimes nests resources differently; do a broad search
        strings_path = None
        for root, _dirs, files in os.walk(jadx_dir):
            if "strings.xml" in files and root.endswith(os.path.join("values")):
                strings_path = os.path.join(root, "strings.xml")
                break

    if strings_path and os.path.exists(strings_path):
        strings_text = read_text_file(strings_path)
        extracted["strings_xml"] = strings_text
        print(f"[Brain 3] ✅ Read strings.xml ({len(strings_text)} chars).")

    return extracted


def detect_framework(apk_path, apktool_output_dir):
    """
    Detects the app framework and extracts the framework-specific core logic,
    UI elements, AND deep context (NOTICES, navigation, menus, etc.).

    Returns a dict:
      {
        "framework": "React Native" | "Flutter" | "Java/Kotlin",
        "code": "<extracted core logic text>",
        "strings_xml": "<strings.xml content, if any>",
        "ui_elements": {"screens": [...], "buttons": [...], "labels": [...], ...},
        "deep_context": "<framework-specific deep context string for LLM>"
      }
    """
    if is_react_native(apk_path, apktool_output_dir):
        print("[Brain 3] \U0001f3af Framework detected: React Native")
        bundle_text = extract_react_native(apk_path)
        rn_ui = extract_rn_ui(bundle_text)
        native_modules = extract_rn_native_modules(apk_path)

        # Build deep context string for RN
        deep_parts = []
        if native_modules:
            deep_parts.append("Native Modules: " + ", ".join(native_modules))

        return {
            "framework": "React Native",
            "code": bundle_text,
            "strings_xml": "",
            "ui_elements": rn_ui,
            "deep_context": "\n".join(deep_parts),
        }

    if is_flutter_apk(apk_path):
        print("[Brain 3] \U0001f3af Framework detected: Flutter")
        flutter_code = extract_flutter(apk_path)
        flutter_ui = extract_flutter_ui(flutter_code)
        notices = extract_flutter_notices(apk_path)

        # Build deep context string for Flutter
        deep_parts = []
        if notices["raw_packages"]:
            deep_parts.append("Dart Packages: " + ", ".join(notices["raw_packages"][:25]))
        if notices["features"]:
            deep_parts.append("Package Features: " + ", ".join(notices["features"]))

        return {
            "framework": "Flutter",
            "code": flutter_code,
            "strings_xml": "",
            "ui_elements": flutter_ui,
            "deep_context": "\n".join(deep_parts),
        }

    print("[Brain 3] \U0001f3af Framework detected: Java/Kotlin (native)")
    jadx_dir = tempfile.mkdtemp(prefix="cyberrak_jadx_")
    try:
        java_data = extract_java(apk_path, jadx_dir)
        # Parse strings.xml map for resolving @string/ refs in layouts
        strings_map = parse_strings_xml_map(apktool_output_dir)
        layout_ui = extract_layout_ui(apktool_output_dir, strings_map)

        # Deep context: navigation graph + menus + arrays
        nav_screens = extract_navigation_graph(apktool_output_dir)
        menu_items = extract_menu_items(apktool_output_dir)
        arrays = extract_arrays_xml(apktool_output_dir)

        deep_parts = []
        if nav_screens:
            deep_parts.append("Navigation Screens: " + ", ".join(s["label"] for s in nav_screens))
        if menu_items:
            deep_parts.append("Menu Items: " + ", ".join(menu_items))
        if arrays:
            for arr_name, arr_items in list(arrays.items())[:5]:
                deep_parts.append(f"Array '{arr_name}': " + ", ".join(arr_items[:10]))

        return {
            "framework": "Java/Kotlin",
            "code": java_data.get("java_code", ""),
            "strings_xml": java_data.get("strings_xml", ""),
            "ui_elements": layout_ui,
            "deep_context": "\n".join(deep_parts),
        }
    finally:
        shutil.rmtree(jadx_dir, ignore_errors=True)
        print(f"[Brain 3] Cleaned up jadx temp dir: {jadx_dir}")


# ==========================================
# 4.5 DEEP APP BLUEPRINT: UI & FEATURE EXTRACTION
# ==========================================

# --- App Feature Signatures Removed ---
# We now rely entirely on the LLM to deduce the app's true function
# based on the deep context extracted from the framework.


def extract_activities(manifest_text):
    """
    Extracts all <activity> declarations from the manifest.
    Returns a list of dicts: [{"name": "...", "label": "...", "is_launcher": bool}]
    Each represents a screen the user can navigate to.
    """
    if not manifest_text:
        return []

    activities = []
    # Find each <activity ...> block (we also need the content up to the closing tag
    # to check for LAUNCHER intent)
    # Split the manifest into activity blocks
    parts = re.split(r'(<activity\b)', manifest_text)

    for i, part in enumerate(parts):
        if part.strip() == '<activity':
            # Reconstruct the full tag + body until next </activity> or next <activity
            block = part + (parts[i + 1] if i + 1 < len(parts) else "")
            name_match = ACTIVITY_NAME_RE.search(block)
            label_match = ACTIVITY_LABEL_RE.search(block)
            is_launcher = bool(LAUNCHER_RE.search(block))

            if name_match:
                full_name = name_match.group(1)
                # Simplify: "com.example.app.MainActivity" -> "MainActivity"
                short_name = full_name.rsplit(".", 1)[-1]
                label = label_match.group(1) if label_match else ""
                # Clean @string/ references
                if label.startswith("@string/"):
                    label = label.replace("@string/", "").replace("_", " ").title()

                activities.append({
                    "name": short_name,
                    "label": label,
                    "is_launcher": is_launcher,
                })

    print(f"[Brain 3] 📱 Screens extracted from manifest: {len(activities)}")
    return activities


def extract_layout_ui(apktool_output_dir, strings_map=None):
    """
    Scans apktool res/layout/*.xml files for buttons, text labels, hints.
    Returns a dict: {"buttons": [...], "labels": [...], "inputs": [...]}

    Only works when apktool successfully decoded the APK (Java/Kotlin path).
    """
    ui = {"buttons": [], "labels": [], "inputs": []}
    layout_dir = os.path.join(apktool_output_dir, "res", "layout")
    if not os.path.isdir(layout_dir):
        return ui

    if strings_map is None:
        strings_map = {}

    def resolve(val):
        """Resolve @string/key references to actual values."""
        if val.startswith("@string/"):
            key = val[len("@string/"):]
            return strings_map.get(key, key.replace("_", " ").title())
        return val

    layout_files = [f for f in os.listdir(layout_dir) if f.endswith(".xml")]
    for lf in layout_files[:20]:  # cap at 20 layouts to avoid slowness
        content = read_text_file(os.path.join(layout_dir, lf))
        if not content:
            continue

        for btn in BUTTON_TEXT_RE.findall(content):
            resolved = resolve(btn)
            if resolved and resolved not in ui["buttons"]:
                ui["buttons"].append(resolved)

        for tv in TEXTVIEW_TEXT_RE.findall(content):
            resolved = resolve(tv)
            if resolved and resolved not in ui["labels"]:
                ui["labels"].append(resolved)

        for hint in HINT_RE.findall(content):
            resolved = resolve(hint)
            if resolved and resolved not in ui["inputs"]:
                ui["inputs"].append(resolved)

        for desc in CONTENT_DESC_RE.findall(content):
            resolved = resolve(desc)
            if resolved and resolved not in ui["labels"]:
                ui["labels"].append(resolved)

    # Cap lists
    ui["buttons"] = ui["buttons"][:15]
    ui["labels"] = ui["labels"][:15]
    ui["inputs"] = ui["inputs"][:10]

    total = len(ui["buttons"]) + len(ui["labels"]) + len(ui["inputs"])
    print(f"[Brain 3] 🖼️ Layout UI elements: {total} (buttons={len(ui['buttons'])}, labels={len(ui['labels'])}, inputs={len(ui['inputs'])})")
    return ui


def parse_strings_xml_map(apktool_output_dir):
    """
    Parses res/values/strings.xml into a dict: {key: value}.
    Used to resolve @string/ references in layout XMLs.
    """
    strings_path = os.path.join(apktool_output_dir, "res", "values", "strings.xml")
    result = {}
    content = read_text_file(strings_path)
    if not content:
        return result

    for match in re.finditer(r'<string\s+name="([^"]+)"[^>]*>([^<]*)</string>', content):
        key, val = match.group(1), match.group(2).strip()
        if val:
            result[key] = val

    print(f"[Brain 3] 📝 Parsed {len(result)} string resources from strings.xml")
    return result


def extract_rn_ui(bundle_text):
    """
    Extracts UI elements from React Native JS bundle.
    Returns: {"screens": [...], "buttons": [...], "has_navigation": bool}
    """
    ui = {"screens": [], "buttons": [], "has_navigation": False}
    if not bundle_text:
        return ui

    # Detect navigation framework
    ui["has_navigation"] = bool(RN_NAV_RE.search(bundle_text))

    # Screen names
    screens = unique(RN_SCREEN_RE.findall(bundle_text))
    # Filter out common React internals
    skip = {"Component", "Fragment", "Provider", "Consumer", "Navigator",
            "Container", "Wrapper", "Handler", "Manager", "Context", "Default",
            "Object", "Function", "Module", "Error", "Promise", "Symbol"}
    ui["screens"] = [s for s in screens if s not in skip][:15]

    # Button labels
    buttons = unique(RN_BUTTON_RE.findall(bundle_text))
    btn_skip = {"true", "false", "null", "undefined", "string", "number",
                "object", "function", "default", "module", "exports"}
    ui["buttons"] = [b for b in buttons if b.lower() not in btn_skip][:15]

    print(f"[Brain 3] ⚛️ React Native UI: {len(ui['screens'])} screens, {len(ui['buttons'])} buttons, nav={ui['has_navigation']}")
    return ui


def extract_flutter_ui(scraped_strings):
    """
    Extracts UI hints from Flutter libapp.so scraped ASCII strings.
    Returns: {"routes": [...], "widgets": [...], "labels": [...]}
    """
    ui = {"routes": [], "widgets": [], "labels": []}
    if not scraped_strings:
        return ui

    # Known Flutter widget class names that indicate UI structure
    flutter_widgets = [
        "Scaffold", "AppBar", "BottomNavigationBar", "FloatingActionButton",
        "TabBar", "Drawer", "BottomSheet", "Dialog", "SnackBar",
        "Card", "ListTile", "GridView", "PageView", "Stepper",
        "NavigationRail", "ExpansionTile", "PopupMenuButton",
    ]

    lines = scraped_strings.split("\n") if isinstance(scraped_strings, str) else scraped_strings

    for line in lines:
        line = line.strip()
        if not line or len(line) < 3:
            continue

        # Check for route patterns: /home, /settings, /scan_result
        route_matches = FLUTTER_ROUTE_RE.findall(line)
        for rm in route_matches:
            if rm not in ui["routes"] and len(rm) > 2:
                ui["routes"].append(rm)

        # Check for known widget names
        for w in flutter_widgets:
            if w in line and w not in ui["widgets"]:
                ui["widgets"].append(w)

        # Collect human-readable labels (capitalized words, 3-30 chars, no code)
        if (3 <= len(line) <= 40
                and line[0].isupper()
                and not any(c in line for c in "{}();=<>[]")
                and " " in line):
            if line not in ui["labels"]:
                ui["labels"].append(line)

    ui["routes"] = unique(ui["routes"])[:12]
    ui["widgets"] = unique(ui["widgets"])[:10]
    ui["labels"] = unique(ui["labels"])[:12]

    print(f"[Brain 3] 🦋 Flutter UI: {len(ui['routes'])} routes, {len(ui['widgets'])} widgets, {len(ui['labels'])} labels")
    return ui


def detect_app_features(manifest_text, code, strings_xml, urls, ui_elements):
    """
    Intelligent feature detector.
    Instead of relying on hardcoded signatures, we pass this responsibility
    to the LLM, which will read the deep context (AssetManifest, pubspec, package.json, etc)
    to deduce the exact features.
    """
    return ["<LLM will deduce true app features from deep context>"]


def detect_mismatches(features_claimed, capabilities_actual, permissions_text):
    """
    Compares what the app CLAIMS to do vs what it ACTUALLY does.
    Only raises alerts when genuine, high-risk operational anomalies are detected.

    Returns a list of human-readable mismatch warnings.
    """
    mismatches = []
    perm_text = (permissions_text or "").lower()

    # 1. Root access is always high risk
    if "Root Access / Superuser" in capabilities_actual:
        mismatches.append(
            "🔴 App contains explicit commands to check or obtain Root/Superuser privileges (/system/bin/su or Magisk/SuperSU)."
        )

    # 2. Accessibility Service (can read entire screen and log keystrokes)
    if "Accessibility Service" in capabilities_actual or "bind_accessibility_service" in perm_text:
        mismatches.append(
            "🔴 App registers an Android Accessibility Service (which can read screen contents and monitor keystrokes)."
        )

    # 3. Device Admin privileges
    if "Device Admin / Lock" in capabilities_actual or "bind_device_admin" in perm_text:
        mismatches.append(
            "🔴 App requests Device Admin privileges (ability to lock device, monitor screen unlock, or prevent uninstallation)."
        )

    # 4. SMS sending/reading without being a communication app
    if "SMS / Text Messages" in capabilities_actual:
        mismatches.append(
            "⚠️ App requests SMS SEND/RECEIVE permissions — verify if this is justified for this app's domain, otherwise it's a premium SMS billing risk."
        )

    # 5. Screen overlays
    if "Overlay / Screen Overlay" in capabilities_actual:
        mismatches.append(
            "⚠️ App requests SYSTEM_ALERT_WINDOW (Screen Overlay) permission — can draw over other apps (potential risk of clickjacking or credential overlays if abused)."
        )

    mismatches = unique(mismatches)
    if mismatches:
        print(f"[Brain 3] 🚨 Suspicious operational alerts detected: {len(mismatches)}")
    return mismatches


def build_app_blueprint(manifest_text, activities, ui_elements, features_claimed,
                        capabilities_actual, mismatches, framework):
    """
    Assembles the final app_blueprint dict sent to the frontend.
    """
    # Build screen list
    screens = []
    for act in activities:
        display = act["label"] or act["name"]
        if act["is_launcher"]:
            display += " (Home)"
        screens.append(display)

    # Add framework-specific screens
    if ui_elements.get("screens"):
        for s in ui_elements["screens"]:
            if s not in screens:
                screens.append(s)
    if ui_elements.get("routes"):
        for r in ui_elements["routes"]:
            display = r.replace("_", " ").title()
            if display not in screens:
                screens.append(display)

    # Collect all buttons
    buttons = list(ui_elements.get("buttons", []))

    # Collect all visible labels
    ui_labels = list(ui_elements.get("labels", []))
    if ui_elements.get("inputs"):
        ui_labels.extend(ui_elements["inputs"])

    blueprint = {
        "framework": framework,
        "screens": screens[:20],
        "buttons": buttons[:15],
        "features_claimed": features_claimed,
        "features_actual": capabilities_actual,
        "ui_labels": ui_labels[:15],
        "mismatches": mismatches,
        "suspicion_flags": len(mismatches),
    }

    print(f"[Brain 3] 📋 App Blueprint: {len(screens)} screens, {len(buttons)} buttons, "
          f"{len(features_claimed)} features, {len(mismatches)} mismatches")
    return blueprint


# ==========================================
# 5. CODE-LEVEL CAPABILITY DETECTION (kept for app.py)
# ==========================================
CAPABILITY_SIGNATURES = {
    "Camera": [
        "android.permission.CAMERA",
        "android.hardware.camera2.CameraManager",
        "android.hardware.camera",
    ],
    "Microphone / Audio Record": [
        "android.permission.RECORD_AUDIO",
        "android.media.MediaRecorder",
        "android.media.AudioRecord",
    ],
    "GPS Location Tracking": [
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "FusedLocationProviderClient",
    ],
    "SMS / Text Messages": [
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.telephony.SmsManager",
    ],
    "Phone Calls / Telephony": [
        "android.permission.CALL_PHONE",
        "android.permission.READ_PHONE_STATE",
        "android.telephony.TelephonyManager",
    ],
    "Contacts / Address Book": [
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.provider.ContactsContract",
    ],
    "Accessibility Service": [
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.accessibilityservice.AccessibilityService",
    ],
    "Root Access / Superuser": [
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "eu.chainfire.supersu",
        "com.noshufou.android.su",
        "com.topjohnwu.magisk",
    ],
    "Network / Internet": [
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
    ],
    "Device Admin / Lock": [
        "android.permission.BIND_DEVICE_ADMIN",
        "android.app.admin.DevicePolicyManager",
    ],
    "Clipboard Access": [
        "android.content.ClipboardManager",
        "android.content.ClipData",
    ],
    "Overlay / Screen Overlay": [
        "android.permission.SYSTEM_ALERT_WINDOW",
        "TYPE_APPLICATION_OVERLAY",
    ],
    "Account Access": [
        "android.permission.GET_ACCOUNTS",
        "android.accounts.AccountManager",
    ],
    "Bluetooth": [
        "android.permission.BLUETOOTH",
        "android.permission.BLUETOOTH_ADMIN",
        "android.permission.BLUETOOTH_CONNECT",
    ],
    "Biometrics / Fingerprint": [
        "android.permission.USE_BIOMETRIC",
        "android.permission.USE_FINGERPRINT",
        "android.hardware.biometrics.BiometricManager",
    ],
    "Screen Capture / Media Projection": [
        "MediaProjectionManager",
        "createScreenCaptureIntent",
    ],
    "NFC": [
        "android.permission.NFC",
        "android.nfc.NfcAdapter",
    ],
}


def detect_capabilities(apk_path, manifest_text):
    """
    CODE-LEVEL CAPABILITY DETECTOR -- scans the manifest tags and .dex bytecode
    with precise signatures to eliminate false positives.
    """
    capabilities = []

    declared = set()
    if manifest_text:
        for feat in USES_FEATURE_RE.findall(manifest_text):
            declared.add(feat.lower())
        for perm in re.findall(r'android\.permission\.([A-Z_]+)', manifest_text):
            declared.add(f"android.permission.{perm}".lower())

    for label, sigs in CAPABILITY_SIGNATURES.items():
        for sig in sigs:
            if sig.lower() in declared or (manifest_text and sig in manifest_text):
                capabilities.append(label)
                break

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            dex_blob = ""
            for name in zf.namelist():
                if name.endswith(".dex"):
                    try:
                        dex_blob += zf.read(name).decode("utf-8", errors="ignore")
                    except Exception:
                        continue
        if dex_blob:
            for label, sigs in CAPABILITY_SIGNATURES.items():
                if label in capabilities:
                    continue
                for sig in sigs:
                    if sig in dex_blob:
                        capabilities.append(label)
                        print(f"[Brain 3] ✅ Capability verified in .dex: {label}")
                        break
    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not scan .dex for capabilities: {e}")

    capabilities = unique(capabilities)
    print(f"[Brain 3] [SUCCESS] Capabilities detected: {len(capabilities)} -> {capabilities}")
    return capabilities


def get_target_ollama_model():
    """
    Queries local Ollama tags endpoint to determine the best available model.
    Prefers OLLAMA_MODEL (gemma4:12b), falls back to any gemma model, then any available model.
    """
    try:
        res = requests.get(OLLAMA_TAGS_URL, timeout=5)
        if res.status_code == 200:
            models = [m.get("name", "") for m in res.json().get("models", [])]
            if OLLAMA_MODEL in models:
                return OLLAMA_MODEL
            # Look for any gemma variant
            gemma_matches = [m for m in models if "gemma" in m.lower()]
            if gemma_matches:
                return gemma_matches[0]
            if models:
                return models[0]
    except Exception:
        pass
    return OLLAMA_MODEL


def clean_think_tags(text):
    """
    Safely strips reasoning/think tags without losing output text.
    """
    if not text:
        return ""
    text = text.strip()
    # Strip full <think>...</think> block
    cleaned = re.sub(r'<think>.*?</think>', '', text, flags=re.DOTALL).strip()
    if cleaned:
        return cleaned
    # If all content was inside <think>...</think> (e.g. cut off mid-thought), strip the tags and return inner text
    return re.sub(r'</?think>', '', text).strip()


def stream_ollama_tokens(prompt):
    """
    Generator that yields individual tokens from Ollama's streaming response.
    Used by the SSE endpoint to stream Brain 3's LLM output to the frontend
    in real-time (like ChatGPT).

    Yields:
      - str tokens one at a time
      - Returns (does not yield) on connection error
    """
    model_name = get_target_ollama_model()

    llm_options = {
        "num_predict": NUM_PREDICT,
        "num_ctx": NUM_CTX,
        "temperature": 0.1,
    }

    payload = {
        "model": model_name,
        "prompt": prompt,
        "stream": True,
        "think": False,
        "options": llm_options,
    }

    print(f"[Brain 3 Stream] Streaming from Ollama '{model_name}' | num_ctx={NUM_CTX} | num_predict={NUM_PREDICT}")

    try:
        response = requests.post(
            OLLAMA_GENERATE_URL,
            json=payload,
            timeout=(OLLAMA_CONNECT_TIMEOUT, OLLAMA_READ_TIMEOUT),
            stream=True,
        )
        if not response.ok:
            print(f"[Brain 3 Stream] Ollama returned HTTP {response.status_code}")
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

            msg = chunk.get("message", {})
            if isinstance(msg, dict) and msg.get("content"):
                yield msg["content"]

            if chunk.get("done", False):
                break

    except requests.exceptions.ConnectionError:
        yield "[LLM Error: Cannot connect to Ollama server]"
    except requests.exceptions.ReadTimeout:
        yield "[LLM Error: Read timeout]"
    except Exception as e:
        yield f"[LLM Error: {str(e)}]"


# ==========================================
# 6. OLLAMA QUERY (STREAMING) — Robust Gemma Engine
# ==========================================
def _stream_ollama_generate(url, payload, timeout):
    """
    Sends a STREAMING request to Ollama and collects the full response by
    reading newline-delimited JSON chunks.

    Streaming prevents the Ollama GIN HTTP server from timing out after ~60s
    on CPU-only inference. Each token generates a chunk, keeping the HTTP
    connection alive indefinitely until generation finishes.

    Returns:
      - str (response text) on success (may be empty string if model generated nothing)
      - None if the server is completely unreachable (connection refused)
    """
    import time as _time
    start = _time.time()
    try:
        response = requests.post(
            url,
            json=payload,
            timeout=(OLLAMA_CONNECT_TIMEOUT, timeout),
            stream=True,
        )
        if not response.ok:
            print(f"[Brain 3] [WARNING] Ollama returned HTTP {response.status_code} from {url}")
            # Try to read error body for diagnostics
            try:
                err_body = response.text[:200]
                print(f"[Brain 3] [WARNING] Response body: {err_body}")
            except Exception:
                pass
            return ""

        collected_text = []
        token_count = 0
        for line in response.iter_lines(decode_unicode=True):
            if not line:
                continue
            try:
                chunk = json.loads(line)
            except json.JSONDecodeError:
                continue

            # /api/generate streams {"response": "token", "done": false}
            token = chunk.get("response", "")
            if token:
                collected_text.append(token)
                token_count += 1

            # /api/chat streams {"message": {"content": "token"}, "done": false}
            msg = chunk.get("message", {})
            if isinstance(msg, dict) and msg.get("content"):
                collected_text.append(msg["content"])
                token_count += 1

            if chunk.get("done", False):
                break

        elapsed = _time.time() - start
        result_text = "".join(collected_text).strip()
        if token_count > 0:
            print(f"[Brain 3] Stream complete: {token_count} tokens, {len(result_text)} chars, {elapsed:.1f}s")
        return result_text

    except requests.exceptions.ConnectionError as err:
        err_str = str(err).encode("ascii", errors="ignore").decode("ascii")
        print(f"[Brain 3] [ERROR] Cannot reach Ollama at {url}: {err_str}")
        return None  # sentinel: server unreachable
    except requests.exceptions.ReadTimeout:
        elapsed = _time.time() - start
        print(f"[Brain 3] [WARNING] Read timeout after {elapsed:.1f}s from {url}")
        return ""  # timeout, not a connection failure
    except Exception as e:
        err_str = str(e).encode("ascii", errors="ignore").decode("ascii")
        print(f"[Brain 3] [WARNING] Streaming request to {url} failed: {err_str}")
        return ""


def query_ollama(prompt):
    """
    Robust Ollama query engine for gemma4:12b on CPU.

    Strategy:
      1. Try /api/generate with full prompt.
      2. If empty response, retry /api/chat (different endpoint, sometimes works).

    Never falls back to a different model — in deployment only gemma4:12b exists.
    """
    model_name = get_target_ollama_model()
    prompt_tokens_est = len(prompt) // 4  # rough estimate: 4 chars per token

    llm_options = {
        "num_predict": NUM_PREDICT,
        "num_ctx": NUM_CTX,
        "temperature": 0.1,
    }

    print(f"[Brain 3] Querying Ollama '{model_name}' | prompt~{prompt_tokens_est}tok | "
          f"num_ctx={NUM_CTX} | num_predict={NUM_PREDICT} | timeout={OLLAMA_READ_TIMEOUT}s")

    # === ATTEMPT 1: /api/generate with full prompt ===
    payload = {
        "model": model_name,
        "prompt": prompt,
        "stream": True,
        "think": False,
        "options": llm_options,
    }
    result = _stream_ollama_generate(OLLAMA_GENERATE_URL, payload, OLLAMA_READ_TIMEOUT)
    if result is None:
        return (f"Brain 3 is offline: Could not connect to local Ollama server at "
                f"{OLLAMA_GENERATE_URL}. Ensure Ollama is running.")
    cleaned = clean_think_tags(result)
    if cleaned:
        print(f"[Brain 3] [SUCCESS] Attempt 1 (/api/generate) returned {len(cleaned)} chars")
        return cleaned

    # === ATTEMPT 2: /api/chat endpoint (sometimes responds when /generate doesn't) ===
    print(f"[Brain 3] Attempt 1 returned empty. Trying /api/chat endpoint...")
    payload_chat = {
        "model": model_name,
        "messages": [{"role": "user", "content": prompt}],
        "stream": True,
        "think": False,
        "options": llm_options,
    }
    result = _stream_ollama_generate(OLLAMA_CHAT_URL, payload_chat, OLLAMA_READ_TIMEOUT)
    if result is not None:
        cleaned = clean_think_tags(result)
        if cleaned:
            print(f"[Brain 3] [SUCCESS] Attempt 2 (/api/chat) returned {len(cleaned)} chars")
            return cleaned

    print("[Brain 3] [WARNING] Both attempts exhausted. Ollama did not produce a response.")
    return "Brain 3 analysis unavailable: The local LLM (gemma4:12b) could not generate a response. The model may still be loading or the prompt was too complex for available memory."


# ==========================================
# 7. PROMPT CONSTRUCTION
# ==========================================
def build_prompt(manifest_data, urls, framework, code, strings_xml, capabilities,
                 app_blueprint=None, static_score=None, dynamic_score=None,
                 ml_info=None, sdk_features=None, deep_context=None, manifest_meta=None):
    """
    Dynamically assembles a single prompt for the LLM with deep context extraction.

    Includes:
    - ML model/label detection results
    - SDK fingerprinting results
    - Framework-specific deep context (NOTICES, navigation, menus)
    - Manifest metadata (meta-data tags, providers, receivers, deep links)
    - UI Blueprint (screens, buttons, features, mismatches)
    - Brain 1 & 2 scores for verdict alignment
    """
    # Fixed data budgets
    clean_manifest = manifest_data[:1200] if manifest_data else "(none)"
    clean_code = code[:2000] if code else "(not extracted)"
    clean_strings = strings_xml[:500] if strings_xml else ""

    # --- Compute ensemble verdict from Brain 1 & 2 scores ---
    ensemble_label = "UNKNOWN"
    score_context_line = ""
    if static_score is not None and dynamic_score is not None:
        combined = dynamic_score * 0.6 + static_score * 0.4
        ensemble_label = "MALICIOUS" if combined >= 50 else "SAFE"
        score_context_line = (f"Brain 1 (Static ML) malware probability: {static_score}%. "
                              f"Brain 2 (Dynamic Sandbox) malware probability: {dynamic_score}%. "
                              f"Combined ML ensemble verdict: {ensemble_label} ({combined:.1f}%).")

    parts = [
         "You are an Expert Android Application Security Analyst.",
        "Analyze this APK based ONLY on the extracted data below. Be objective and evidence-driven.",
        "Rules:",
        "- Do NOT assume malicious intent from standard Android APIs or common permissions.",
        "- Do NOT blindly follow the ML score — form YOUR OWN independent conclusion from the evidence.",
        "- If the extracted code, permissions, or behavior contradict the ML score, trust the extracted evidence.",
        "- If you get any pretty(small) amount of probability that it is malecious or suspicous then make the result that oriented",
        "- Don't show below questions to the users , make the result point based and objective",
        "- If apk has capabilites of the malecious then show it as suspicious or malecious instead of safe",
        "- If it has clear all info then result should be safe oriented",
    ]

    # Inject ML score as reference context (NOT as a forced verdict)
    if score_context_line:
        parts += [
            "",
            "== ML SCORE (Reference Only) ==",
            score_context_line,
            "NOTE: The ML scores above are from automated pattern-matching models. They are a useful reference",
            "but may be wrong. Your analysis should be based on the ACTUAL extracted evidence below.",
            "If you find concrete evidence of malicious behavior (data theft, SMS abuse, overlay attacks, etc.),",
            "flag it as MALICIOUS even if the ML score says SAFE. Similarly, if the code is clearly benign,",
            "flag it as SAFE even if the ML score says MALICIOUS.",
        ]

    parts += [
        "",
        "Answer these 5 questions:",
        "1. What is inside this app? (screens, UI, implementation details)",
        "2. What is the app's true operational purpose? Be highly specific (e.g., 'Farming assistant with leaf disease detection using TensorFlow Lite') using clues from the extracted strings, assets, ML models, package dependencies, or package names.",
        "3. What specific legitimate user features does it provide? List each feature.",
        "4. Any genuine security concerns? Check for: suspicious permission combinations, data exfiltration URLs, overlay/accessibility abuse, SMS interception, or mismatch between claimed purpose and actual capabilities.",
        "5. Final Verdict: Based on YOUR analysis of the evidence, is this app SAFE or MALICIOUS? Explain why with specific evidence.",
        "",
        f"Framework: {framework}",
    ]

    # --- HIGH-VALUE DEEP CONTEXT (placed before code for priority) ---

    # ML Models and Labels (highest signal-to-noise ratio)
    if ml_info:
        ml_lines = []
        if ml_info.get("models"):
            for m in ml_info["models"]:
                ml_lines.append(f"  Model: {m['name']} ({m['size_kb']}KB)")
        if ml_info.get("labels"):
            ml_lines.append(f"  Classification Labels: {', '.join(ml_info['labels'][:20])}")
        if ml_info.get("data_files"):
            ml_lines.append(f"  Data Files: {', '.join(ml_info['data_files'][:10])}")
        if ml_lines:
            parts += ["", "ML MODELS & DATA:", "\n".join(ml_lines)]

    # SDK Fingerprint (confirmed integrations)
    if sdk_features:
        parts += ["", "SDK INTEGRATIONS:", ", ".join(sdk_features[:15])]

    # Framework-specific deep context (NOTICES packages, navigation, menus)
    if deep_context:
        parts += ["", "DEEP CONTEXT:", deep_context[:1500]]

    # Manifest metadata (meta-data, providers, receivers, deep links)
    if manifest_meta:
        meta_lines = []
        if manifest_meta.get("deep_links"):
            meta_lines.append("Deep Links: " + ", ".join(manifest_meta["deep_links"]))
        if manifest_meta.get("receivers"):
            meta_lines.append("Receivers: " + ", ".join(manifest_meta["receivers"][:8]))
        if manifest_meta.get("meta_data"):
            # Only include interesting meta-data keys
            interesting = {k: v for k, v in manifest_meta["meta_data"].items()
                          if any(kw in k.lower() for kw in ["firebase", "google", "api", "key", "version", "channel"])}
            if interesting:
                meta_lines.append("Meta-data: " + ", ".join(f"{k}={v}" for k, v in list(interesting.items())[:5]))
        if meta_lines:
            parts += ["", "MANIFEST METADATA:", "\n".join(meta_lines)]

    # --- STANDARD CONTEXT ---
    parts += [
        "",
        "PERMISSIONS & SERVICES:",
        clean_manifest,
        "",
        "URLS:",
        urls if urls else "(none)",
        "",
        "CODE:",
        clean_code,
    ]

    if clean_strings:
        parts += ["", "STRINGS:", clean_strings]

    if capabilities:
        parts += ["", "CAPABILITIES:", ", ".join(capabilities)]

    # Add compact UI blueprint for LLM context
    if app_blueprint:
        ui_lines = []
        screens = app_blueprint.get("screens", [])
        buttons = app_blueprint.get("buttons", [])
        features = app_blueprint.get("features_claimed", [])
        if screens:
            ui_lines.append("Screens: " + ", ".join(screens[:8]))
        if buttons:
            ui_lines.append("Buttons: " + ", ".join(buttons[:8]))
        if features:
            ui_lines.append("Features: " + ", ".join(features[:6]))
        mismatches = app_blueprint.get("mismatches", [])
        if mismatches:
            ui_lines.append("ALERTS: " + "; ".join(mismatches[:3]))
        if ui_lines:
            parts += ["", "APP UI BLUEPRINT:", "\n".join(ui_lines)]

    prompt = "\n".join(parts)

    if len(prompt) > MAX_PROMPT_CHARS:
        print(f"[Brain 3] [WARNING] Prompt too large ({len(prompt)} chars) - truncating to {MAX_PROMPT_CHARS}.")
        prompt = prompt[:MAX_PROMPT_CHARS]

    print(f"[Brain 3] Final prompt: {len(prompt)} chars (~{len(prompt)//4} tokens) | budget={MAX_PROMPT_CHARS} chars")
    return prompt


# ==========================================
# 8. MAIN ORCHESTRATION
# ==========================================
def run_llm_analysis(apk_path, static_score=None, dynamic_score=None):
    """
    Main Brain 3 entry point (called by app.py).

    Runs the Deep App Blueprint + LLM pipeline:
      1. Universal Anchors: Manifest + URLs (for ALL apps).
      2. Framework Detection + UI Element Extraction.
      3. App Feature Detection (leaf scanner, weather, etc.).
      4. Mismatch Detection (UI vs actual behavior).
      5. Builds a dynamic prompt with UI blueprint + Brain 1/2 scores.
      6. Queries Ollama (gemma4:12b) and returns the LLM summary + blueprint.

    Accepts optional static_score and dynamic_score from Brain 1 & 2 so the
    LLM verdict stays consistent with the ML ensemble results.

    Returns a dict:
      {
        "summary": "...",
        "prompt": "...",
        "app_blueprint": { ... }
      }
    Never raises -- always returns a dict so the scan pipeline survives.
    """
    apktool_dir = tempfile.mkdtemp(prefix="cyberrak_apktool_")

    try:
        # --- Universal Anchors ---
        manifest_text = load_manifest(apk_path, apktool_dir)
        manifest_data = extract_manifest_data(manifest_text)
        urls = extract_urls(apk_path)

        # --- Deep Context: Universal Extractors (ALL frameworks) ---
        ml_info = extract_ml_models_and_labels(apk_path)
        sdk_features = fingerprint_sdks(apk_path)
        manifest_meta = extract_manifest_metadata(manifest_text)

        # --- Framework Detection + Specific Extraction + UI Elements + Deep Context ---
        framework_info = detect_framework(apk_path, apktool_dir)
        framework = framework_info.get("framework", "Unknown")
        code = framework_info.get("code", "")
        strings_xml = framework_info.get("strings_xml", "")
        ui_elements = framework_info.get("ui_elements", {})
        deep_context = framework_info.get("deep_context", "")

        # --- Activity/Screen extraction from manifest ---
        activities = extract_activities(manifest_text)

        # --- Code-level capability detection ---
        capabilities = detect_capabilities(apk_path, manifest_text)

        # --- App Feature Detection (what the app claims to do) ---
        features_claimed = detect_app_features(
            manifest_text, code, strings_xml, urls, ui_elements
        )

        # --- Mismatch Detection (UI vs actual behavior) ---
        mismatches = detect_mismatches(features_claimed, capabilities, manifest_data)

        # --- Build the full app blueprint ---
        app_blueprint = build_app_blueprint(
            manifest_text, activities, ui_elements,
            features_claimed, capabilities, mismatches, framework
        )

        # --- If we found absolutely nothing, report gracefully ---
        if not manifest_text and not urls and not code:
            return {
                "summary": ("Brain 3 could not extract a readable blueprint from this APK. "
                            "The file may be malformed or unsupported."),
                "prompt": "",
                "app_blueprint": app_blueprint,
            }

        # --- Build dynamic prompt & query the LLM ---
        # Pass Brain 1 & 2 scores so the LLM verdict stays aligned
        prompt = build_prompt(
            manifest_data, "\n".join(urls), framework, code,
            strings_xml, capabilities, app_blueprint,
            static_score=static_score, dynamic_score=dynamic_score,
            ml_info=ml_info, sdk_features=sdk_features,
            deep_context=deep_context, manifest_meta=manifest_meta
        )

        print("\n" + "="*80)
        print("========== [Brain 3 DEBUG] EXTRACTED APK BLUEPRINT & PROMPT SENT TO OLLAMA ==========")
        print("="*80)
        print(prompt)
        print("="*80 + "\n")

        llm_summary = query_ollama(prompt)

        print(f"[Brain 3] [SUCCESS] LLM analysis complete. Response length: {len(llm_summary)} chars")
        return {
            "summary": llm_summary,
            "prompt": prompt,
            "app_blueprint": app_blueprint,
        }

    except Exception as e:
        print(f"[Brain 3] [ERROR] run_llm_analysis failed: {e}")
        return {
            "summary": f"Brain 3 analysis error: {str(e)}",
            "prompt": "",
            "app_blueprint": {},
        }

    finally:
        shutil.rmtree(apktool_dir, ignore_errors=True)
        print(f"[Brain 3] Cleaned up apktool temp dir: {apktool_dir}")


def prepare_llm_context(apk_path, static_score=None, dynamic_score=None):
    """
    Performs all APK extraction (manifest, URLs, framework detection, blueprint)
    and builds the LLM prompt WITHOUT querying Ollama.
    
    Used by the SSE streaming endpoint so it can:
      1. Send the extraction results (blueprint, prompt) immediately.
      2. Then stream the LLM tokens separately using stream_ollama_tokens().
    
    Returns a dict:
      {
        "prompt": "...",
        "app_blueprint": { ... },
        "error": None or "error message"
      }
    """
    apktool_dir = tempfile.mkdtemp(prefix="cyberrak_apktool_")

    try:
        # --- Universal Anchors ---
        manifest_text = load_manifest(apk_path, apktool_dir)
        manifest_data = extract_manifest_data(manifest_text)
        urls = extract_urls(apk_path)

        # --- Deep Context: Universal Extractors (ALL frameworks) ---
        ml_info = extract_ml_models_and_labels(apk_path)
        sdk_features = fingerprint_sdks(apk_path)
        manifest_meta = extract_manifest_metadata(manifest_text)

        # --- Framework Detection + Specific Extraction + UI Elements + Deep Context ---
        framework_info = detect_framework(apk_path, apktool_dir)
        framework = framework_info.get("framework", "Unknown")
        code = framework_info.get("code", "")
        strings_xml = framework_info.get("strings_xml", "")
        ui_elements = framework_info.get("ui_elements", {})
        deep_context = framework_info.get("deep_context", "")

        # --- Activity/Screen extraction from manifest ---
        activities = extract_activities(manifest_text)

        # --- Code-level capability detection ---
        capabilities = detect_capabilities(apk_path, manifest_text)

        # --- App Feature Detection ---
        features_claimed = detect_app_features(
            manifest_text, code, strings_xml, urls, ui_elements
        )

        # --- Mismatch Detection ---
        mismatches = detect_mismatches(features_claimed, capabilities, manifest_data)

        # --- Build the full app blueprint ---
        app_blueprint = build_app_blueprint(
            manifest_text, activities, ui_elements,
            features_claimed, capabilities, mismatches, framework
        )

        # --- If we found absolutely nothing ---
        if not manifest_text and not urls and not code:
            return {
                "prompt": "",
                "app_blueprint": app_blueprint,
                "error": "Brain 3 could not extract a readable blueprint from this APK.",
            }

        # --- Build dynamic prompt ---
        prompt = build_prompt(
            manifest_data, "\n".join(urls), framework, code,
            strings_xml, capabilities, app_blueprint,
            static_score=static_score, dynamic_score=dynamic_score,
            ml_info=ml_info, sdk_features=sdk_features,
            deep_context=deep_context, manifest_meta=manifest_meta
        )

        print("\n" + "="*80)
        print("========== [Brain 3 DEBUG] EXTRACTED APK BLUEPRINT & PROMPT SENT TO OLLAMA ==========")
        print("="*80)
        print(prompt)
        print("="*80 + "\n")

        return {
            "prompt": prompt,
            "app_blueprint": app_blueprint,
            "error": None,
        }

    except Exception as e:
        print(f"[Brain 3] [ERROR] prepare_llm_context failed: {e}")
        return {
            "prompt": "",
            "app_blueprint": {},
            "error": f"Brain 3 extraction error: {str(e)}",
        }

    finally:
        shutil.rmtree(apktool_dir, ignore_errors=True)
        print(f"[Brain 3] Cleaned up apktool temp dir: {apktool_dir}")


# ==========================================
# 9. STANDALONE TESTING
# ==========================================
if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        test_apk = sys.argv[1]
    else:
        test_apk = os.path.join(BASE_DIR, "uploads", "Clock.apk")

    print("\n--- CyberRakshak Brain 3 (Universal Framework Extractor) Diagnostics ---")
    if os.path.exists(test_apk):
        summary = run_llm_analysis(test_apk)
        print(f"\n[Brain 3] LLM SUMMARY:\n{summary}")
    else:
        print(f"To test this script directly, pass an APK path:\n    python llm_engine.py <path/to/app.apk>")

def stream_ollama_chat(messages):
    model_name = get_target_ollama_model()

    llm_options = {
        'num_predict': NUM_PREDICT,
        'num_ctx': NUM_CTX,
        'temperature': 0.1,
    }

    payload = {
        'model': model_name,
        'messages': messages,
        'stream': True,
        'options': llm_options,
    }

    print(f'[Brain 3 Chat] Streaming chat from Ollama {model_name}')

    try:
        response = requests.post(
            OLLAMA_CHAT_URL,
            json=payload,
            timeout=(OLLAMA_CONNECT_TIMEOUT, OLLAMA_READ_TIMEOUT),
            stream=True,
        )
        if not response.ok:
            yield f'[LLM Error: Ollama returned HTTP {response.status_code}]'
            return

        for line in response.iter_lines(decode_unicode=True):
            if not line:
                continue
            try:
                chunk = json.loads(line)
            except json.JSONDecodeError:
                continue

            msg = chunk.get('message', {})
            if isinstance(msg, dict) and msg.get('content'):
                yield msg['content']

            if chunk.get('done', False):
                break

    except Exception as e:
        yield f'[LLM Error: {str(e)}]'

