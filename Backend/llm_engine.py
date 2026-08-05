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
import tempfile
import zipfile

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
    os.path.join(os.getcwd(), "apktool.jar"),        # current working dir
    "apktool",                                        # apktool CLI on system PATH
]

# jadx: searched on system PATH (or set to the full exe path if you have it)
JADX_CANDIDATES = ["jadx", "jadx.bat"]

# The team's Ollama instance serves gemma4:12b on 127.0.0.1:11434.
OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"
OLLAMA_GENERATE_URL = "http://127.0.0.1:11434/api/generate"
OLLAMA_CHAT_URL = "http://127.0.0.1:11434/api/chat"
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "gemma4:12b")
OLLAMA_FALLBACK_MODEL = os.environ.get("OLLAMA_FALLBACK", "qwen2.5-coder:latest")

# --- Timeout configuration -------------------------------------------------
# CPU-only inference is SLOW (~260-500 ms/token). Ollama's built-in GIN HTTP
# handler has a ~60 s non-streaming timeout that kills requests. STREAMING mode
# solves this because the server sends chunks continuously, keeping the HTTP
# connection alive. We set a generous Python-side read timeout.
OLLAMA_CONNECT_TIMEOUT = 15      # seconds to establish connection
OLLAMA_READ_TIMEOUT = 300        # seconds total for streaming response on CPU

# --- Extraction size limits ------------------------------------------------
# Kept SMALL because on CPU, prompt evaluation alone is ~500 ms/token for
# gemma4:12b. An 800-token prompt = 400 seconds of prompt-eval.
# Smaller prompt + smaller num_predict = the scan finishes within timeout.
MAX_URLS = 10                 # keep a unique list of the first 10 URLs
MAX_BUNDLE_CHARS = 1500       # React Native: first 1,500 chars of the bundle
MAX_FLUTTER_STRINGS = 800     # Flutter: first 800 chars of scraped strings
MAX_JAVA_CHARS = 1500         # Java/Kotlin: first 1,500 chars of MainActivity
MAX_PROMPT_CHARS = 2500       # hard safety cap on the WHOLE prompt sent to Ollama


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


def extract_urls(apk_path):
    """
    Reads the RAW .apk file in binary mode (ignoring decode errors) and uses the
    regex `https?://...` to harvest hardcoded URLs. Returns a unique list capped
    at MAX_URLS (20), or [] if the file is unreadable.
    """
    urls = []
    try:
        with open(apk_path, "rb") as f:
            raw_bytes = f.read()

        blob_text = raw_bytes.decode("utf-8", errors="ignore")
        for url in URL_RE.findall(blob_text):
            if url not in urls:
                urls.append(url)
            if len(urls) >= MAX_URLS:
                break

        print(f"[Brain 3] ✅ URLs: {len(urls)} unique found in APK binary.")
    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not scan APK binary for URLs: {e}")
    return urls


def extract_manifest_apktool(apk_path, output_dir):
    """
    PRIMARY manifest extraction. Runs:
        java -jar apktool.jar d -f -s <apk_path> -o <temp_output_dir>
    The `-s` flag keeps only resources/XML and SKIPS the heavy smali/Java code.

    Returns the AndroidManifest.xml text, or "" on any failure.
    """
    apktool_path = find_apktool()
    if not apktool_path:
        print("[Brain 3] apktool.jar not found -> using zipfile/Androguard fallback.")
        return ""

    cmd = ["java", "-jar", apktool_path, "d", "-f", "-s", apk_path, "-o", output_dir]
    print(f"[Brain 3] Running Apktool: {' '.join(cmd)}")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        print("[Brain 3] ❌ Apktool timed out after 180 seconds.")
        return ""
    except FileNotFoundError:
        print("[Brain 3] ❌ Java not found. Please install a Java JRE to run Apktool.")
        return ""
    except Exception as e:
        print(f"[Brain 3] ❌ Apktool failed: {e}")
        return ""

    if result.returncode != 0:
        print(f"[Brain 3] ❌ Apktool failed:\n{result.stdout}\n{result.stderr}")
        return ""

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
    PATH A: Reads assets/index.android.bundle straight from the APK zip and
    returns the first MAX_BUNDLE_CHARS (3,000) characters as text. Returns "" if missing.
    """
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            if "assets/index.android.bundle" not in zf.namelist():
                return ""
            raw = zf.read("assets/index.android.bundle")
        text = raw.decode("utf-8", errors="replace")
        print(f"[Brain 3] ✅ React Native bundle found ({len(text)} chars).")
        return text[:MAX_BUNDLE_CHARS]
    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not read React Native bundle: {e}")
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
    PATH B: Flutter apps cannot be decompiled to Dart. Instead we open libapp.so
    in binary mode and use regex b'[ -~]{5,}' to scrape continuous human-readable
    English strings. Returns the first MAX_FLUTTER_STRINGS (1,500) chars, or "" if none.
    """
    strings_text = ""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            # Find the first libapp.so entry (usually lib/arm64-v8a/libapp.so)
            so_entry = next((n for n in zf.namelist() if n.endswith("libapp.so")), None)
            if not so_entry:
                return ""
            raw = zf.read(so_entry)

        scraped = [m.group().decode("utf-8", errors="replace") for m in ASCII_STRING_RE.finditer(raw)]
        strings_text = "\n".join(scraped)
        print(f"[Brain 3] ✅ Flutter libapp.so scraped ({len(strings_text)} chars total).")
        return strings_text[:MAX_FLUTTER_STRINGS]
    except Exception as e:
        print(f"[Brain 3] ⚠️ Could not scrape Flutter libapp.so: {e}")
        return ""


def find_jadx():
    """Locate the jadx executable. Returns path or None if not found."""
    for candidate in JADX_CANDIDATES:
        found = shutil.which(candidate)
        if found:
            return found
    return None


def find_main_activity(jadx_dir):
    """
    Recursively searches the JADX output for a file named `MainActivity.java`.
    Returns its path, or None if not found.
    """
    for root, _dirs, files in os.walk(jadx_dir):
        for fname in files:
            if fname == "MainActivity.java":
                return os.path.join(root, fname)
    return None


def extract_java(apk_path, jadx_dir):
    """
    PATH C: Java/Kotlin fallback. Runs `jadx -d <temp_jadx_dir> <apk_path>`, then
    reads MainActivity.java (first MAX_JAVA_CHARS / 3,000 chars) + res/values/strings.xml.

    Returns a dict with the framework code and the strings.xml, or an empty dict
    if JADX fails (in which case we just send Manifest + URLs to the LLM).
    """
    jadx_path = find_jadx()
    if not jadx_path:
        print("[Brain 3] ⚠️ jadx not found on PATH. Sending Manifest + URLs only.")
        return {}

    cmd = [jadx_path, "-d", jadx_dir, apk_path]
    print(f"[Brain 3] Running JADX: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            print(f"[Brain 3] ❌ JADX failed:\n{result.stdout}\n{result.stderr}")
            return {}
    except subprocess.TimeoutExpired:
        print("[Brain 3] ❌ JADX timed out after 300 seconds.")
        return {}
    except Exception as e:
        print(f"[Brain 3] ❌ JADX error: {e}")
        return {}

    extracted = {}

    main_activity = find_main_activity(jadx_dir)
    if main_activity:
        code = read_text_file(main_activity, MAX_JAVA_CHARS)
        extracted["java_code"] = code
        print(f"[Brain 3] ✅ Read MainActivity.java ({len(code)} chars).")
    else:
        print("[Brain 3] ⚠️ MainActivity.java not found in JADX output.")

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
    Detects the app framework and extracts the framework-specific core logic
    AND UI elements (screens, buttons, labels).

    Returns a dict:
      {
        "framework": "React Native" | "Flutter" | "Java/Kotlin",
        "code": "<extracted core logic text>",
        "strings_xml": "<strings.xml content, if any>",
        "ui_elements": {"screens": [...], "buttons": [...], "labels": [...], ...}
      }
    """
    if is_react_native(apk_path, apktool_output_dir):
        print("[Brain 3] \U0001f3af Framework detected: React Native")
        bundle_text = extract_react_native(apk_path)
        rn_ui = extract_rn_ui(bundle_text)
        return {
            "framework": "React Native",
            "code": bundle_text,
            "strings_xml": "",
            "ui_elements": rn_ui,
        }

    if is_flutter_apk(apk_path):
        print("[Brain 3] \U0001f3af Framework detected: Flutter")
        flutter_code = extract_flutter(apk_path)
        flutter_ui = extract_flutter_ui(flutter_code)
        return {
            "framework": "Flutter",
            "code": flutter_code,
            "strings_xml": "",
            "ui_elements": flutter_ui,
        }

    print("[Brain 3] \U0001f3af Framework detected: Java/Kotlin (native)")
    jadx_dir = tempfile.mkdtemp(prefix="cyberrak_jadx_")
    try:
        java_data = extract_java(apk_path, jadx_dir)
        # Parse strings.xml map for resolving @string/ refs in layouts
        strings_map = parse_strings_xml_map(apktool_output_dir)
        layout_ui = extract_layout_ui(apktool_output_dir, strings_map)
        return {
            "framework": "Java/Kotlin",
            "code": java_data.get("java_code", ""),
            "strings_xml": java_data.get("strings_xml", ""),
            "ui_elements": layout_ui,
        }
    finally:
        shutil.rmtree(jadx_dir, ignore_errors=True)
        print(f"[Brain 3] Cleaned up jadx temp dir: {jadx_dir}")


# ==========================================
# 4.5 DEEP APP BLUEPRINT: UI & FEATURE EXTRACTION
# ==========================================

# --- App Feature Signatures -------------------------------------------------
# Maps user-facing feature names to keywords found in code/strings/URLs.
# These are searched case-insensitively across ALL extracted text.
APP_FEATURE_SIGNATURES = {
    "Leaf / Plant Scanner": ["leaf", "plant", "disease", "crop", "agriculture", "agri", "phytopathology", "botanical"],
    "Weather Detector": ["weather", "forecast", "temperature", "humidity", "climate", "meteorolog", "rain", "wind speed"],
    "QR / Barcode Scanner": ["qr", "barcode", "zxing", "scanner", "scan code", "qr_scan"],
    "Payment / Banking": ["payment", "upi", "bank", "wallet", "transaction", "razorpay", "paytm", "phonepe", "gpay"],
    "Social Media / Chat": ["chat", "messenger", "friend", "post", "feed", "story", "social", "follow"],
    "E-Commerce / Shopping": ["cart", "checkout", "product", "shop", "buy", "order", "wishlist", "catalog"],
    "Health / Fitness": ["health", "fitness", "step", "heart rate", "bmi", "calorie", "workout", "medical"],
    "Education / Learning": ["course", "lesson", "quiz", "exam", "study", "tutorial", "learn", "classroom"],
    "News / Media": ["news", "article", "headline", "breaking", "media", "newspaper", "bulletin"],
    "File Manager": ["file manager", "folder", "browse files", "storage", "file explorer"],
    "Calculator": ["calculator", "calculate", "arithmetic", "math"],
    "Flashlight / Torch": ["flashlight", "torch", "lamp", "light"],
    "Photo Editor": ["photo edit", "filter", "crop", "brightness", "collage", "image editor"],
    "Video Player": ["video player", "media player", "play video", "streaming", "subtitle"],
    "Music Player": ["music player", "playlist", "audio player", "equalizer", "song"],
    "Maps / Navigation": ["map", "navigation", "direction", "route", "gps", "nearby"],
    "Notes / Todo": ["note", "todo", "task", "reminder", "memo", "checklist"],
    "VPN / Proxy": ["vpn", "proxy", "tunnel", "anonymo"],
    "Cleaner / Booster": ["clean", "boost", "junk", "optimize", "speed up", "ram clean"],
    "Antivirus / Security": ["antivirus", "malware scan", "virus", "security scan", "threat"],
    "Wallpaper / Theme": ["wallpaper", "theme", "launcher", "icon pack", "home screen"],
    "Alarm / Clock": ["alarm", "clock", "timer", "stopwatch", "world clock"],
}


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
    Cross-framework feature detector. Scans ALL extracted text for feature
    keywords to determine what the app claims to do.

    Returns a list of detected feature names.
    """
    # Build one big lowercase search blob from all extracted text
    search_parts = []
    if manifest_text:
        search_parts.append(manifest_text.lower())
    if code:
        search_parts.append(code.lower())
    if strings_xml:
        search_parts.append(strings_xml.lower())
    if urls:
        search_parts.append(" ".join(urls).lower() if isinstance(urls, list) else urls.lower())

    # Include UI element text
    if ui_elements:
        for key in ["buttons", "labels", "inputs", "screens", "routes"]:
            items = ui_elements.get(key, [])
            if items:
                search_parts.append(" ".join(items).lower())

    blob = " ".join(search_parts)
    if not blob:
        return []

    detected = []
    for feature, keywords in APP_FEATURE_SIGNATURES.items():
        for kw in keywords:
            if kw.lower() in blob:
                detected.append(feature)
                break

    detected = unique(detected)
    print(f"[Brain 3] 🏷️ App features detected: {len(detected)} -> {detected}")
    return detected


def detect_mismatches(features_claimed, capabilities_actual, permissions_text):
    """
    Compares what the app CLAIMS to do (features from UI/strings) vs what it
    ACTUALLY does (permissions/API calls). Flags suspicious mismatches.

    Returns a list of human-readable mismatch warnings.
    """
    mismatches = []
    perm_text = (permissions_text or "").lower()

    # Define which capabilities are suspicious for which claimed features
    INNOCENT_FEATURES = {
        "Calculator", "Flashlight / Torch", "Alarm / Clock", "Notes / Todo",
        "Wallpaper / Theme",
    }
    SPYWARE_CAPABILITIES = {
        "Camera", "Microphone / Audio Record", "SMS / Text Messages",
        "Phone Calls / Telephony", "Contacts / Address Book",
        "Accessibility / Keylogger", "Root Access / Superuser",
        "Device Admin / Lock", "Screen Capture / Screenshot",
    }

    # Check if a simple utility app has spy capabilities
    claimed_set = set(features_claimed)
    is_innocent = bool(claimed_set & INNOCENT_FEATURES) and not (claimed_set - INNOCENT_FEATURES)

    if is_innocent:
        for cap in capabilities_actual:
            if cap in SPYWARE_CAPABILITIES:
                app_type = ", ".join(claimed_set & INNOCENT_FEATURES)
                mismatches.append(
                    f"⚠️ This '{app_type}' app has hidden {cap} capability — highly suspicious"
                )

    # Check for Accessibility Service (common in spyware/keyloggers)
    if "accessibilityservice" in perm_text or "Accessibility / Keylogger" in capabilities_actual:
        if "Antivirus / Security" not in features_claimed:
            mismatches.append(
                "🔴 App registers an Accessibility Service (can read everything on screen, log keystrokes)"
            )

    # Check for Device Admin (can lock phone, wipe data)
    if "device_admin" in perm_text or "Device Admin / Lock" in capabilities_actual:
        mismatches.append(
            "🔴 App requests Device Admin privileges (can lock phone, wipe data, prevent uninstall)"
        )

    # Check for SMS access without being a messaging app
    if ("send_sms" in perm_text or "read_sms" in perm_text) and "Social Media / Chat" not in features_claimed:
        mismatches.append(
            "⚠️ App can read/send SMS but is not a messaging app — possible OTP theft or premium SMS fraud"
        )

    # Check for Root access
    if "Root Access / Superuser" in capabilities_actual:
        mismatches.append(
            "🔴 App attempts to gain Root/Superuser access — extreme risk"
        )

    # Check for overlay (screen overlay attacks)
    if "Overlay / Screen Overlay" in capabilities_actual:
        if "Payment / Banking" not in features_claimed:
            mismatches.append(
                "⚠️ App can draw overlays on screen — possible clickjacking or phishing overlay"
            )

    # Cleaner/Booster apps are often malware fronts
    if "Cleaner / Booster" in features_claimed:
        mismatches.append(
            "⚠️ 'Cleaner/Booster' apps are a common malware disguise — verify carefully"
        )

    mismatches = unique(mismatches)
    if mismatches:
        print(f"[Brain 3] 🚨 Suspicious mismatches: {len(mismatches)}")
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
        "android.hardware.Camera",
        "android.hardware.camera2.CameraManager",
        "android.hardware.camera",
    ],
    "Microphone / Audio Record": [
        "android.media.MediaRecorder",
        "android.media.AudioRecord",
        "android.media.AudioSource.MIC",
        "android.media.AudioSource.VOICE_RECOGNITION",
    ],
    "GPS Location Tracking": [
        "android.location.LocationManager",
        "android.location.Location",
        "android.location.GpsStatus",
        "FusedLocationProviderClient",
        "com.google.android.gms.location",
    ],
    "SMS / Text Messages": [
        "android.telephony.SmsManager",
        "android.telephony.SmsMessage",
        "android.provider.Telephony.Sms",
    ],
    "Phone Calls / Telephony": [
        "android.telephony.TelephonyManager",
        "android.telecom.TelecomManager",
        "android.content.Intent.ACTION_CALL",
    ],
    "Contacts / Address Book": [
        "android.provider.ContactsContract",
        "android.provider.Contacts",
    ],
    "Accessibility / Keylogger": [
        "android.accessibilityservice.AccessibilityService",
        "onAccessibilityEvent",
    ],
    "Root Access / Superuser": [
        "su",
        "Superuser",
        "com.noshufou.android.su",
        "eu.chainfire.supersu",
    ],
    "Network Exfiltration": [
        "java.net.HttpURLConnection",
        "okhttp3.OkHttpClient",
        "java.net.Socket",
        "android.webkit.WebView",
    ],
    "Device Admin / Lock": [
        "android.app.admin.DeviceAdminReceiver",
        "android.app.admin.DevicePolicyManager",
    ],
    "Clipboard Reader": [
        "android.content.ClipboardManager",
        "android.content.ClipData",
    ],
    "Overlay / Screen Overlay": [
        "TYPE_APPLICATION_OVERLAY",
        "SYSTEM_ALERT_WINDOW",
        "android.view.WindowManager",
    ],
    "Account Access": [
        "android.accounts.AccountManager",
        "android.accounts.Account",
    ],
    "Bluetooth": [
        "android.bluetooth.BluetoothAdapter",
        "android.bluetooth.BluetoothSocket",
    ],
    "Biometrics / Fingerprint": [
        "android.hardware.fingerprint.FingerprintManager",
        "android.hardware.biometrics.BiometricManager",
    ],
    "Screen Capture / Screenshot": [
        "MediaProjection",
        "VirtualDisplay",
        "android.hardware.display.VirtualDisplay",
    ],
    "NFC": [
        "android.nfc.NfcAdapter",
        "android.nfc.tech.Ndef",
    ],
}


def detect_capabilities(apk_path, manifest_text):
    """
    CODE-LEVEL CAPABILITY DETECTOR -- scans the manifest <uses-feature> tags and
    the .dex bytecode for known API signatures. Returns a list of friendly labels.
    """
    capabilities = []

    declared = set()
    if manifest_text:
        for feat in USES_FEATURE_RE.findall(manifest_text):
            declared.add(feat.lower())
        for perm in re.findall(r'android\.permission\.([A-Z_]+)', manifest_text):
            declared.add(perm.lower())

    for label, sigs in CAPABILITY_SIGNATURES.items():
        for sig in sigs:
            if any(sig.lower() in d for d in declared):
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
                        print(f"[Brain 3] ✅ Capability detected in .dex: {label}")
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


# ==========================================
# 6. OLLAMA QUERY (STREAMING)
# ==========================================
def _stream_ollama_generate(url, payload, timeout):
    """
    Sends a STREAMING request to Ollama's /api/generate endpoint and
    collects the full response by reading newline-delimited JSON chunks.

    Streaming prevents the Ollama GIN HTTP server from timing out after ~60s
    on CPU-only inference. Each token generates a chunk, keeping the HTTP
    connection alive indefinitely until generation finishes.

    Returns the assembled response text (may be empty on failure).
    """
    try:
        response = requests.post(
            url,
            json=payload,
            timeout=(OLLAMA_CONNECT_TIMEOUT, timeout),
            stream=True,
        )
        if not response.ok:
            print(f"[Brain 3] [WARNING] Ollama returned HTTP {response.status_code} from {url}")
            return ""

        collected_text = []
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

            # /api/chat streams {"message": {"content": "token"}, "done": false}
            msg = chunk.get("message", {})
            if isinstance(msg, dict) and msg.get("content"):
                collected_text.append(msg["content"])

            if chunk.get("done", False):
                break

        return "".join(collected_text).strip()

    except requests.exceptions.ConnectionError as err:
        err_str = str(err).encode("ascii", errors="ignore").decode("ascii")
        print(f"[Brain 3] [ERROR] Cannot reach Ollama at {url}: {err_str}")
        return None  # sentinel: server unreachable
    except Exception as e:
        err_str = str(e).encode("ascii", errors="ignore").decode("ascii")
        print(f"[Brain 3] [WARNING] Streaming request to {url} failed: {err_str}")
        return ""


def query_ollama(prompt):
    """
    Sends the combined prompt to the local Ollama server using STREAMING mode
    and returns the LLM's text response (error message string on total failure).

    Uses streaming to avoid Ollama's internal GIN HTTP ~60s timeout on
    CPU-only inference. Each generated token sends a chunk, keeping the
    connection alive for the full generation.
    """
    model_name = get_target_ollama_model()

    # Common options: small context window + limited generation for CPU speed
    llm_options = {
        "num_predict": 150,       # max tokens to generate (keep low for CPU)
        "num_ctx": 2048,          # smaller context window = faster KV-cache
        "temperature": 0.2,
    }

    payload_generate = {
        "model": model_name,
        "prompt": prompt,
        "stream": True,           # STREAMING to avoid server timeout
        "think": False,
        "options": llm_options,
    }

    payload_chat = {
        "model": model_name,
        "messages": [{"role": "user", "content": prompt}],
        "stream": True,           # STREAMING
        "think": False,
        "options": llm_options,
    }

    print(f"[Brain 3] Querying Ollama model '{model_name}' (streaming=True, num_ctx=2048, think=False)...")

    # 1. Try /api/generate first (streaming)
    result = _stream_ollama_generate(OLLAMA_GENERATE_URL, payload_generate, OLLAMA_READ_TIMEOUT)
    if result is None:
        # Server completely unreachable
        return (f"Brain 3 is offline: Could not connect to local Ollama server at "
                f"{OLLAMA_GENERATE_URL}. Ensure Ollama is running.")
    cleaned = clean_think_tags(result)
    if cleaned:
        print(f"[Brain 3] [SUCCESS] /api/generate returned {len(cleaned)} chars")
        return cleaned

    # 2. Fallback to /api/chat endpoint (streaming)
    print(f"[Brain 3] Fallback to streaming chat endpoint ({OLLAMA_CHAT_URL})...")
    result = _stream_ollama_generate(OLLAMA_CHAT_URL, payload_chat, OLLAMA_READ_TIMEOUT)
    if result is not None:
        cleaned = clean_think_tags(result)
        if cleaned:
            print(f"[Brain 3] [SUCCESS] /api/chat returned {len(cleaned)} chars")
            return cleaned

    # 3. Fallback retry with lighter model
    if model_name != OLLAMA_FALLBACK_MODEL:
        print(f"[Brain 3] Retrying with fallback model '{OLLAMA_FALLBACK_MODEL}' (streaming)...")
        payload_generate["model"] = OLLAMA_FALLBACK_MODEL
        result = _stream_ollama_generate(OLLAMA_GENERATE_URL, payload_generate, OLLAMA_READ_TIMEOUT)
        if result is not None:
            cleaned = clean_think_tags(result)
            if cleaned:
                print(f"[Brain 3] [SUCCESS] Fallback model returned {len(cleaned)} chars")
                return cleaned

    print("[Brain 3] [WARNING] Ollama returned an empty response from all endpoints and models.")
    return "Brain 3 execution warning: Ollama model request timed out or returned server error."


# ==========================================
# 7. PROMPT CONSTRUCTION
# ==========================================
def build_prompt(manifest_data, urls, framework, code, strings_xml, capabilities,
                 app_blueprint=None):
    """
    Dynamically assembles a single prompt for the LLM that explicitly states the
    detected framework so the model has the right context.
    Instructions and questions are placed at the TOP so they are never truncated.

    Now includes a compact UI Blueprint section so the LLM can evaluate whether
    the app's visible UI matches its actual behavior.

    IMPORTANT: On CPU-only Ollama, every extra token costs ~500ms of prompt eval.
    Keep the prompt as compact as possible (target < 400 tokens \u2248 1600 chars).
    """
    # Aggressively truncate fields to keep total prompt under ~400 tokens for CPU
    clean_manifest = manifest_data[:800] if manifest_data else "(none)"
    clean_code = code[:800] if code else "(not extracted)"
    clean_strings = strings_xml[:400] if strings_xml else ""

    parts = [
        "You are a Senior Malware Analyst. Respond directly without reasoning tags.",
        "Analyze this Android app and answer concisely:",
        "1. What is inside this app? (screens, buttons, features)",
        "2. What is the app's true motive?",
        "3. What features does it provide the user?",
        "4. Does the UI match the permissions? Any hidden behavior?",
        "5. Is this Safe or Malware?",
        "",
        f"Framework: {framework}",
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
            ui_lines.append("Detected Features: " + ", ".join(features[:6]))
        mismatches = app_blueprint.get("mismatches", [])
        if mismatches:
            ui_lines.append("ALERTS: " + "; ".join(mismatches[:3]))
        if ui_lines:
            parts += ["", "APP UI BLUEPRINT:", "\n".join(ui_lines)]

    prompt = "\n".join(parts)

    if len(prompt) > MAX_PROMPT_CHARS:
        print(f"[Brain 3] [WARNING] Prompt too large ({len(prompt)} chars) - truncating to {MAX_PROMPT_CHARS}.")
        prompt = prompt[:MAX_PROMPT_CHARS]

    print(f"[Brain 3] Final prompt size: {len(prompt)} chars (~{len(prompt)//4} tokens est.)")
    return prompt


# ==========================================
# 8. MAIN ORCHESTRATION
# ==========================================
def run_llm_analysis(apk_path):
    """
    Main Brain 3 entry point (called by app.py).

    Runs the Deep App Blueprint + LLM pipeline:
      1. Universal Anchors: Manifest + URLs (for ALL apps).
      2. Framework Detection + UI Element Extraction.
      3. App Feature Detection (leaf scanner, weather, etc.).
      4. Mismatch Detection (UI vs actual behavior).
      5. Builds a dynamic prompt with UI blueprint.
      6. Queries Ollama (gemma4:12b) and returns the LLM summary + blueprint.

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

        # --- Framework Detection + Specific Extraction + UI Elements ---
        framework_info = detect_framework(apk_path, apktool_dir)
        framework = framework_info.get("framework", "Unknown")
        code = framework_info.get("code", "")
        strings_xml = framework_info.get("strings_xml", "")
        ui_elements = framework_info.get("ui_elements", {})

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
        prompt = build_prompt(
            manifest_data, "\n".join(urls), framework, code,
            strings_xml, capabilities, app_blueprint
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
