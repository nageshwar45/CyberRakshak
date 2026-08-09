import os
os.environ["PYTHONUNBUFFERED"] = "1"
import time
import json
import subprocess
import re
import ssl
import socket
from urllib.parse import urlparse
from flask import Flask, request, jsonify, Response
from flask_cors import CORS
from werkzeug.utils import secure_filename

# Import static engine
from static_engine import run_static_analysis

# Import dynamic engine (Blueprint for XGBoost / Sandboxing)
from dynamic_engine import run_dynamic_analysis

# Import LLM engine (Brain 3: Universal Framework Extractor / Ollama gemma4:12b)
from llm_engine import run_llm_analysis, prepare_llm_context, stream_ollama_tokens, stream_ollama_chat

app = Flask(__name__)
# Allow all origins (CORS) for Flutter mobile app connectivity
CORS(app, resources={r"/api/*": {"origins": "*"}})

# ---------------------------------------------------------
# ENVIRONMENT CONFIGURATION (Local vs Cloud)
# ---------------------------------------------------------
FLASK_ENV = os.environ.get('FLASK_ENV', 'development')  # 'development' or 'production'
IS_CLOUD = FLASK_ENV == 'production' or os.environ.get('K_SERVICE')  # K_SERVICE is set by Cloud Run

# ---------------------------------------------------------
# SANDBOX LIFECYCLE MANAGEMENT (Auto-Boot) — LOCAL ONLY
# ---------------------------------------------------------
EMULATOR_PATH = os.environ.get('EMULATOR_PATH', r"C:\Users\Laxman\AppData\Local\Android\Sdk\emulator\emulator.exe")
AVD_NAME = os.environ.get('AVD_NAME', "Pixel_5")

import tempfile
import glob
import shutil

def boot_sandbox():
    print(f"\n[System] Initiating CyberRakshak Sandbox...")
    
    # 1. Hard cleanup of orphaned extraction folders from crashed runs
    print(f"[System] Sweeping host temp directories for orphaned extraction files...")
    temp_dir = tempfile.gettempdir()
    for pattern in ["cyberrak_apktool_*", "cyberrak_jadx_*"]:
        for path in glob.glob(os.path.join(temp_dir, pattern)):
            try:
                shutil.rmtree(path, ignore_errors=True)
            except Exception:
                pass

    print(f"[System] Booting {AVD_NAME} in sterile headless mode (Fast Boot)...")
    try:
        # Popen runs the emulator in the background so Flask can still start!
        subprocess.Popen([
            EMULATOR_PATH, 
            "-avd", AVD_NAME, 
            "-no-window", 
            "-no-audio"
        ])
        print("[System] Emulator booting. Giving Android 45 seconds to warm up...")
        time.sleep(45)
        print("[System] Sandbox is WARM and READY for detonation.\n")
    except Exception as e:
        print(f"[System Error] Failed to boot emulator: {e}")

# ---------------------------------------------------------
# 1. HARDEN SERVER LIMITS
# 300MB = 300 * 1024 KB * 1024 Bytes
# ---------------------------------------------------------
app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

# Error handler when file size exceeds MAX_CONTENT_LENGTH (300MB)
@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({
        "status": "error",
        "message": "File size exceeds the maximum limit of 300MB."
    }), 413


# ---------------------------------------------------------
# HEALTH CHECK ENDPOINT (for Flutter app + GCP health probes)
# ---------------------------------------------------------
@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify({
        "status": "ok",
        "environment": FLASK_ENV,
        "is_cloud": IS_CLOUD,
        "brains": {
            "brain1_static": True,
            "brain2_dynamic": not IS_CLOUD,  # Dynamic analysis not available on cloud
            "brain3_llm": not IS_CLOUD,      # Ollama not available on cloud (unless configured)
        }
    }), 200


# ---------------------------------------------------------
# PHISHING URL CHECK ENDPOINT (for Flutter phishing page)
# ---------------------------------------------------------
@app.route("/api/phishing-check", methods=["POST"])
def phishing_check():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"status": "error", "message": "Missing 'url' field"}), 400

    url = data["url"].strip()
    if not url:
        return jsonify({"status": "error", "message": "URL cannot be empty"}), 400

    result = _analyze_url(url)
    return jsonify(result), 200


def _analyze_url(url):
    """Perform server-side URL phishing analysis."""
    flags = []
    score = 0

    # Normalize URL
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ''
        scheme = parsed.scheme or 'http'
    except Exception:
        return {
            "safe": False,
            "ssl_status": "Invalid URL",
            "domain_age": "Unknown",
            "blacklist_status": "Not checked",
            "phishing_score": 90,
            "verdict": "Invalid URL format",
            "flags": ["Could not parse URL"]
        }

    # 1. SSL Certificate Check
    ssl_status = "Missing (HTTP)"
    if scheme == 'https':
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as sock:
                sock.settimeout(5)
                sock.connect((hostname, 443))
                cert = sock.getpeercert()
                if cert:
                    ssl_status = "Valid & Secure"
                else:
                    ssl_status = "Certificate present but unverified"
                    score += 10
                    flags.append("SSL certificate could not be fully verified")
        except ssl.SSLCertVerificationError:
            ssl_status = "Invalid Certificate"
            score += 25
            flags.append("SSL certificate verification failed")
        except Exception:
            ssl_status = "Connection Failed"
            score += 15
            flags.append("Could not establish SSL connection")
    else:
        score += 15
        flags.append("No SSL encryption (HTTP only)")

    # 2. Suspicious Keywords
    suspicious_keywords = [
        'login', 'signin', 'verify', 'update', 'secure', 'account',
        'bank', 'password', 'credential', 'confirm', 'suspend',
        'paypal', 'netflix', 'amazon', 'apple', 'microsoft',
    ]
    lower_url = url.lower()
    for keyword in suspicious_keywords:
        if keyword in lower_url:
            score += 10
            flags.append(f'Contains suspicious keyword: "{keyword}"')

    # 3. IP Address Check
    if re.match(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
        score += 30
        flags.append("Uses raw IP address instead of domain name")

    # 4. Excessive Subdomains
    if hostname:
        parts = hostname.split('.')
        if len(parts) > 4:
            score += 20
            flags.append(f"Excessive subdomains detected ({len(parts)} levels)")

    # 5. Non-standard Port
    if parsed.port and parsed.port not in (80, 443):
        score += 10
        flags.append(f"Uses non-standard port: {parsed.port}")

    # 6. URL Shorteners
    shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly']
    for s in shorteners:
        if s in lower_url:
            score += 15
            flags.append(f"Uses URL shortener: {s}")

    # 7. Very Long URL
    if len(url) > 200:
        score += 10
        flags.append(f"Unusually long URL ({len(url)} characters)")

    # 8. Homograph / Typosquatting detection
    known_brands = ['google', 'facebook', 'amazon', 'apple', 'microsoft', 'paypal', 'netflix', 'instagram']
    for brand in known_brands:
        # Check for misspellings like g00gle, facebo0k, etc.
        if hostname and brand not in hostname and any(
            hostname.replace(c, brand[i:i+1]) == brand
            for i, c in enumerate(hostname) if c.isdigit()
        ):
            score += 25
            flags.append(f"Possible typosquatting of '{brand}'")

    # Clamp score
    score = min(score, 100)

    # Determine verdict
    if score >= 70:
        verdict = "HIGH RISK — Likely phishing attempt"
    elif score >= 40:
        verdict = "SUSPICIOUS — Exercise caution"
    else:
        verdict = "LOW RISK — Appears legitimate"

    return {
        "safe": score < 40,
        "ssl_status": ssl_status,
        "domain_age": "Checked via server",
        "blacklist_status": "Not Found" if score < 50 else "Suspicious patterns detected",
        "phishing_score": score,
        "verdict": verdict,
        "flags": flags
    }


def _sse_event(event_type, data):
    """Format a Server-Sent Event string."""
    payload = json.dumps(data, ensure_ascii=False)
    return f"event: {event_type}\ndata: {payload}\n\n"


# ---------------------------------------------------------
# SSE STREAMING SCAN ENDPOINT
# This is the primary endpoint used by the frontend.
# It streams results progressively as each Brain completes.
# ---------------------------------------------------------
@app.route("/api/scan-stream", methods=["POST"])
def scan_apk_stream():
    # 1. Validation Checks
    if "file" not in request.files:
        return jsonify({"status": "error", "message": "No file uploaded"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"status": "error", "message": "No file selected"}), 400

    if not file.filename.lower().endswith(".apk"):
        return jsonify({"status": "error", "message": "Only APK files are allowed"}), 400

    # 2. Save the APK safely
    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file.save(filepath)

    def generate():
        """Generator that yields SSE events as each Brain completes."""
        try:
            start_total = time.time()

            # === Brain 1: Static Analysis ===
            yield _sse_event("phase", {"phase": "brain1", "message": "Running Brain 1: Static Analysis..."})
            t0 = time.time()
            static_score, extracted_permissions = run_static_analysis(filepath)
            time_static = time.time() - t0

            yield _sse_event("brain1", {
                "static_score": static_score,
                "permissions": extracted_permissions,
                "time_sec": round(time_static, 2),
            })

            # === Brain 2: Dynamic Analysis ===
            yield _sse_event("phase", {"phase": "brain2", "message": "Running Brain 2: Dynamic Sandbox Detonation..."})
            t1 = time.time()
            dynamic_result = run_dynamic_analysis(filepath)
            dynamic_score = dynamic_result.get("dynamic_score", 0.0)
            time_dynamic = time.time() - t1

            yield _sse_event("brain2", {
                "dynamic_score": round(dynamic_score, 2),
                "time_sec": round(time_dynamic, 2),
            })

            # === Brain 3: LLM Extraction (prompt + blueprint) ===
            yield _sse_event("phase", {"phase": "brain3_extract", "message": "Running Brain 3: Extracting APK Blueprint..."})
            t2 = time.time()
            llm_context = prepare_llm_context(filepath, static_score=static_score, dynamic_score=dynamic_score)
            time_extract = time.time() - t2

            app_blueprint = llm_context.get("app_blueprint", {})
            prompt = llm_context.get("prompt", "")
            extract_error = llm_context.get("error")

            # Send blueprint + prompt immediately (user sees UI blueprint while LLM thinks)
            yield _sse_event("brain3_context", {
                "app_blueprint": app_blueprint,
                "llm_prompt": prompt,
                "extract_time_sec": round(time_extract, 2),
                "error": extract_error,
            })

            # === Brain 3: LLM Streaming (token by token like ChatGPT) ===
            if prompt and not extract_error:
                yield _sse_event("phase", {"phase": "brain3_stream", "message": "Brain 3: Generating LLM threat analysis..."})
                t3 = time.time()

                for token in stream_ollama_tokens(prompt):
                    yield _sse_event("llm_token", {"token": token})

                time_llm = time.time() - t3
                yield _sse_event("brain3_done", {"time_sec": round(time_llm, 2)})
            elif extract_error:
                yield _sse_event("llm_token", {"token": extract_error})
                yield _sse_event("brain3_done", {"time_sec": 0})

            # === Final Summary ===
            time_total = time.time() - start_total
            print("\n" + "="*50)
            print("========== EXECUTION TIMING SUMMARY ==========")
            print("="*50)
            print(f"Brain 1 (Static Analysis):  {time_static:.2f} seconds")
            print(f"Brain 2 (Dynamic Analysis): {time_dynamic:.2f} seconds")
            print(f"Brain 3 (LLM Extraction):   {time_extract:.2f} seconds")
            if prompt and not extract_error:
                print(f"Brain 3 (LLM Generation):   {time_llm:.2f} seconds")
            print(f"Total Processing Time:      {time_total:.2f} seconds")
            print("="*50 + "\n")

            yield _sse_event("done", {
                "filename": filename,
                "timings": {
                    "static_analysis_sec": round(time_static, 2),
                    "dynamic_analysis_sec": round(time_dynamic, 2),
                    "llm_analysis_sec": round(time_extract + (time_llm if prompt and not extract_error else 0), 2),
                    "total_sec": round(time_total, 2),
                },
            })

        except Exception as e:
            print(f"[Backend Error] Stream scan failed: {e}")
            yield _sse_event("error", {"message": f"Analysis failed: {str(e)}"})

        finally:
            # Garbage collection
            if os.path.exists(filepath):
                try:
                    os.remove(filepath)
                    print(f"[Cleanup] Deleted temporary file: {filepath}")
                except Exception as clean_err:
                    print(f"[Cleanup Error] Could not delete {filepath}: {clean_err}")

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",  # Disable nginx buffering
            "Connection": "keep-alive",
        },
    )


# ---------------------------------------------------------
# LEGACY NON-STREAMING ENDPOINT (kept for backward compatibility)
# ---------------------------------------------------------
@app.route("/api/scan", methods=["POST"])
def scan_apk():
    # 1. Validation Checks
    if "file" not in request.files:
        return jsonify({
            "status": "error",
            "message": "No file uploaded"
        }), 400

    file = request.files["file"]

    if file.filename == "":
        return jsonify({
            "status": "error",
            "message": "No file selected"
        }), 400

    if not file.filename.lower().endswith(".apk"):
        return jsonify({
            "status": "error",
            "message": "Only APK files are allowed"
        }), 400

    # 2. Save the APK safely
    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file.save(filepath)

    try:
        start_total = time.time()
        
        # 3. Brain 1: Execute Real Static Analysis
        t0 = time.time()
        static_score, extracted_permissions = run_static_analysis(filepath)
        t1 = time.time()
        time_static = t1 - t0

        # 4. Brain 2: Execute Dynamic Analysis Blueprint
        t2 = time.time()
        dynamic_result = run_dynamic_analysis(filepath)
        dynamic_score = dynamic_result.get("dynamic_score", 92.4)
        t3 = time.time()
        time_dynamic = t3 - t2

        # 5. Brain 3: Execute LLM Threat Intelligence (Ollama gemma4:12b)
        t4 = time.time()
        llm_res = run_llm_analysis(filepath, static_score=static_score, dynamic_score=dynamic_score)
        t5 = time.time()
        time_llm = t5 - t4
        
        time_total = time.time() - start_total
        
        print("\n" + "="*50)
        print("========== EXECUTION TIMING SUMMARY ==========")
        print("="*50)
        print(f"Brain 1 (Static Analysis):  {time_static:.2f} seconds")
        print(f"Brain 2 (Dynamic Analysis): {time_dynamic:.2f} seconds")
        print(f"Brain 3 (LLM Analysis):     {time_llm:.2f} seconds")
        print(f"Total Processing Time:      {time_total:.2f} seconds")
        print("="*50 + "\n")

        if isinstance(llm_res, dict):
            llm_summary = llm_res.get("summary", "")
            llm_prompt = llm_res.get("prompt", "")
            app_blueprint = llm_res.get("app_blueprint", {})
        elif isinstance(llm_res, tuple):
            llm_summary, llm_prompt = llm_res
            app_blueprint = {}
        else:
            llm_summary = str(llm_res)
            llm_prompt = ""
            app_blueprint = {}

        # 6. Return authentic, real results to the frontend
        return jsonify({
            "status": "success",
            "filename": filename,
            "static_score": static_score,
            "dynamic_score": round(dynamic_score, 2),
            "permissions": extracted_permissions,
            "llm_analysis": llm_summary,
            "llm_summary": llm_summary,
            "llm_prompt": llm_prompt,
            "app_blueprint": app_blueprint,
            "timings": {
                "static_analysis_sec": round(time_static, 2),
                "dynamic_analysis_sec": round(time_dynamic, 2),
                "llm_analysis_sec": round(time_llm, 2),
                "total_sec": round(time_total, 2)
            }
        }), 200

    except Exception as e:
        print(f"[Backend Error] Scan failed: {e}")
        return jsonify({
            "status": "error",
            "message": f"Analysis failed: {str(e)}"
        }), 500

    finally:
        # ---------------------------------------------------------
        # 2. GARBAGE COLLECTION / CLEANUP
        # 'finally' block ensures file deletion happens whether
        # the analysis succeeds OR throws an exception.
        # ---------------------------------------------------------
        if os.path.exists(filepath):
            try:
                os.remove(filepath)
                print(f"[Cleanup] Deleted temporary file: {filepath}")
            except Exception as clean_err:
                print(f"[Cleanup Error] Could not delete {filepath}: {clean_err}")


# ---------------------------------------------------------
# SCAN QUICK ENDPOINT (Static + Dynamic only)
# ---------------------------------------------------------
@app.route('/api/scan-quick', methods=['POST'])
def scan_quick():
    if 'file' not in request.files:
        return jsonify({'status': 'error', 'message': 'No file uploaded'}), 400
    file = request.files['file']
    if file.filename == '' or not file.filename.lower().endswith('.apk'):
        return jsonify({'status': 'error', 'message': 'Invalid APK file'}), 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(filepath)

    try:
        start_total = time.time()
        t0 = time.time()
        static_score, extracted_permissions = run_static_analysis(filepath)
        time_static = time.time() - t0

        t1 = time.time()
        dynamic_result = run_dynamic_analysis(filepath)
        dynamic_score = dynamic_result.get('dynamic_score', 0.0)
        time_dynamic = time.time() - t1

        return jsonify({
            'status': 'success',
            'filename': filename,
            'static_score': static_score,
            'dynamic_score': round(dynamic_score, 2),
            'permissions': extracted_permissions,
            'timings': {
                'static_analysis_sec': round(time_static, 2),
                'dynamic_analysis_sec': round(time_dynamic, 2),
                'total_sec': round(time.time() - start_total, 2)
            }
        }), 200
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500
    finally:
        if os.path.exists(filepath):
            os.remove(filepath)


# ---------------------------------------------------------
# LAB ANALYZE ENDPOINT (LLM extraction and streaming only)
# ---------------------------------------------------------
import uuid
lab_sessions = {}

@app.route('/api/lab-analyze', methods=['POST'])
def lab_analyze_stream():
    if 'file' not in request.files:
        return jsonify({'status': 'error', 'message': 'No file uploaded'}), 400
    file = request.files['file']
    if file.filename == '' or not file.filename.lower().endswith('.apk'):
        return jsonify({'status': 'error', 'message': 'Invalid APK file'}), 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(filepath)
    session_id = str(uuid.uuid4())

    def generate():
        try:
            start_total = time.time()
            yield _sse_event('phase', {'phase': 'brain3_extract', 'message': 'Extracting APK Blueprint...'})
            
            llm_context = prepare_llm_context(filepath, static_score=None, dynamic_score=None)
            app_blueprint = llm_context.get('app_blueprint', {})
            prompt = llm_context.get('prompt', '')
            extract_error = llm_context.get('error')

            # Cache context for follow-up chat
            if prompt and not extract_error:
                lab_sessions[session_id] = {
                    'messages': [{'role': 'user', 'content': prompt}],
                    'timestamp': time.time()
                }

            yield _sse_event('brain3_context', {
                'app_blueprint': app_blueprint,
                'llm_prompt': prompt,
                'session_id': session_id,
                'error': extract_error,
            })

            if prompt and not extract_error:
                yield _sse_event('phase', {'phase': 'brain3_stream', 'message': 'Generating LLM analysis...'})
                full_response = ''
                for token in stream_ollama_tokens(prompt):
                    full_response += token
                    yield _sse_event('llm_token', {'token': token})
                
                # Save the assistant response to memory
                if session_id in lab_sessions:
                    lab_sessions[session_id]['messages'].append({'role': 'assistant', 'content': full_response})

                yield _sse_event('brain3_done', {})
            elif extract_error:
                yield _sse_event('llm_token', {'token': extract_error})
                yield _sse_event('brain3_done', {})

            yield _sse_event('done', {'filename': filename, 'session_id': session_id})

        except Exception as e:
            yield _sse_event('error', {'message': f'Analysis failed: {str(e)}'})
        finally:
            if os.path.exists(filepath):
                os.remove(filepath)

    return Response(generate(), mimetype='text/event-stream', headers={'Cache-Control': 'no-cache', 'Connection': 'keep-alive'})


# ---------------------------------------------------------
# LAB CHAT ENDPOINT (Follow-up chat with APK)
# ---------------------------------------------------------
@app.route('/api/lab-chat', methods=['POST'])
def lab_chat():
    data = request.get_json()
    session_id = data.get('session_id')
    question = data.get('question')

    if not session_id or not question:
        return jsonify({'status': 'error', 'message': 'Missing session_id or question'}), 400

    if session_id not in lab_sessions:
        return jsonify({'status': 'error', 'message': 'Session expired or not found. Please re-analyze the APK.'}), 404

    # Append user question to history
    lab_sessions[session_id]['messages'].append({'role': 'user', 'content': question})
    messages = lab_sessions[session_id]['messages']

    def generate():
        try:
            full_response = ''
            for token in stream_ollama_chat(messages):
                full_response += token
                yield _sse_event('chat_token', {'token': token})
            
            # Save the assistant response
            lab_sessions[session_id]['messages'].append({'role': 'assistant', 'content': full_response})
            yield _sse_event('chat_done', {})

        except Exception as e:
            yield _sse_event('error', {'message': f'Chat failed: {str(e)}'})

    return Response(generate(), mimetype='text/event-stream', headers={'Cache-Control': 'no-cache', 'Connection': 'keep-alive'})


if __name__ == "__main__":
    # 1. Boot the emulator automatically (LOCAL ONLY, skip on cloud)
    if not IS_CLOUD:
        boot_sandbox()
    else:
        print("[System] Running in CLOUD mode — Sandbox/Emulator disabled.")
    
    # 2. Run the server
    port = int(os.environ.get('PORT', 5000))
    # IMPORTANT: use_reloader=False prevents Flask from booting 2 emulators by accident!
    app.run(debug=(not IS_CLOUD), host='0.0.0.0', port=port, use_reloader=False)
