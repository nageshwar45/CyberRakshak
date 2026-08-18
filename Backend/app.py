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

# Import Phishing Engine (7-Layer Phishing Fortress)
from phishing_engine import run_phishing_analysis, run_phishing_analysis_streaming

# Import Task Queue System (Multi-User Support)
from task_queue import emulator_queue, llm_queue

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
# PHISHING URL CHECK ENDPOINT (7-Layer Phishing Fortress)
# ---------------------------------------------------------
@app.route("/api/phishing-check", methods=["POST"])
def phishing_check():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"status": "error", "message": "Missing 'url' field"}), 400

    url = data["url"].strip()
    if not url:
        return jsonify({"status": "error", "message": "URL cannot be empty"}), 400

    # Fast Reachability Check
    try:
        import requests
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
        check_url = url if url.startswith(("http://", "https://")) else "https://" + url
        requests.get(check_url, headers=headers, stream=True, timeout=4, verify=False)
    except requests.exceptions.RequestException:
        return jsonify({"status": "error", "message": "This URL does not exist or is currently unreachable."}), 400

    # Run the 7-Layer Phishing Fortress (without LLM for speed)
    include_llm = data.get("include_llm", False)
    result = run_phishing_analysis(url, include_llm=include_llm)
    return jsonify(result), 200


# ---------------------------------------------------------
# PHISHING URL SSE STREAMING ENDPOINT (Layer-by-Layer)
# ---------------------------------------------------------
@app.route("/api/phishing-stream", methods=["POST"])
def phishing_stream():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"status": "error", "message": "Missing 'url' field"}), 400

    url = data["url"].strip()
    if not url:
        return jsonify({"status": "error", "message": "URL cannot be empty"}), 400

    include_llm = data.get("include_llm", True)

    def generate():
        """Generator that yields SSE events as each layer completes."""
        try:
            # Fast Reachability Check
            yield _sse_event("phase", {"phase": "validation", "message": "Verifying URL exists..."})
            try:
                import requests
                headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
                check_url = url if url.startswith(("http://", "https://")) else "https://" + url
                requests.get(check_url, headers=headers, stream=True, timeout=4, verify=False)
            except requests.exceptions.RequestException:
                yield _sse_event("error", {"message": "This URL does not exist or is currently unreachable."})
                return

            for event_type, event_data in run_phishing_analysis_streaming(url, include_llm=include_llm):
                yield _sse_event(event_type, event_data)
        except Exception as e:
            print(f"[Backend Error] Phishing stream failed: {e}")
            yield _sse_event("error", {"message": f"Analysis failed: {str(e)}"})

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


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
        print(f"[Debug] /api/scan-stream 400 Error: 'file' not in request.files. Available keys: {list(request.files.keys())}")
        return jsonify({"status": "error", "message": "No file uploaded"}), 400

    file = request.files["file"]
    if file.filename == "":
        print(f"[Debug] /api/scan-stream 400 Error: empty filename.")
        return jsonify({"status": "error", "message": "No file selected"}), 400

    if not file.filename.lower().endswith(".apk"):
        print(f"[Debug] /api/scan-stream 400 Error: not an apk. Got: '{file.filename}'")
        return jsonify({"status": "error", "message": "Only APK files are allowed"}), 400

    # 2. Save the APK safely with a unique ID to prevent concurrent overwrite
    unique_id = str(uuid.uuid4())[:8]
    original_name = secure_filename(file.filename)
    filename = f"{unique_id}_{original_name}"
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

            # === Brain 2: Dynamic Analysis (QUEUE-PROTECTED) ===
            yield _sse_event("phase", {"phase": "brain2", "message": "Running Brain 2: Dynamic Sandbox Detonation..."})
            task_id = emulator_queue.enqueue(filename)
            yield _sse_event("queue_task_id", {"task_id": task_id})

            # Wait for our turn (with queue position updates)
            t1 = time.time()
            got_turn = False
            for event in emulator_queue.wait_for_turn_stream(task_id, timeout=1800):
                if event is True:
                    got_turn = True
                    yield _sse_event("queue", {"position": 0, "estimated_wait_sec": 0, "message": "Acquired sandbox!"})
                    break
                elif event is False:
                    got_turn = False
                    break
                elif isinstance(event, int):
                    est_wait = int(event * emulator_queue.get_avg_processing_time())
                    yield _sse_event("queue", {
                        "position": event,
                        "estimated_wait_sec": est_wait,
                        "message": f"You are #{event} in sandbox queue. Estimated wait: ~{est_wait} sec"
                    })

            if not got_turn:
                yield _sse_event("queue_timeout", {"message": "Queue wait cancelled or timeout exceeded."})
                dynamic_score = 0.0
                time_dynamic = time.time() - t1
            else:
                try:
                    dynamic_result = run_dynamic_analysis(filepath)
                    dynamic_score = dynamic_result.get("dynamic_score", 0.0)
                    time_dynamic = time.time() - t1
                finally:
                    emulator_queue.release(task_id)

            yield _sse_event("brain2", {
                "dynamic_score": round(dynamic_score, 2),
                "time_sec": round(time_dynamic, 2),
            })

            # === Brain 3: LLM Extraction & Streaming ===
            time_extract = 0.0
            time_llm = 0.0
            prompt = ""
            extract_error = None
            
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

            # === Brain 3: LLM Streaming (SEMAPHORE-PROTECTED) ===
            if prompt and not extract_error:
                t3 = time.time()

                task_id = llm_queue.enqueue(f"Brain 3 LLM {filename}")
                yield _sse_event("queue_task_id", {"task_id": task_id})
                
                llm_queue_acquired = False
                for result in llm_queue.wait_for_turn_stream(task_id, timeout=1800):
                    if result is True:
                        llm_queue_acquired = True
                        yield _sse_event("queue", {"position": 0, "estimated_wait_sec": 0, "message": "LLM acquired!"})
                        break
                    elif result is False:
                        break
                    else:
                        est_wait = int(result * llm_queue.get_avg_processing_time())
                        yield _sse_event("queue", {
                            "position": result,
                            "estimated_wait_sec": est_wait,
                            "message": f"You are #{result} in LLM queue. Estimated wait: ~{est_wait} sec"
                        })

                if llm_queue_acquired:
                    yield _sse_event("phase", {"phase": "brain3_stream", "message": "Brain 3: Generating LLM threat analysis..."})
                    try:
                        for token in stream_ollama_tokens(prompt):
                            yield _sse_event("llm_token", {"token": token})
                    finally:
                        llm_queue.release(task_id)
                else:
                    yield _sse_event("llm_token", {"token": "[LLM is busy with another request or cancelled. Please try again shortly.]"})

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
# SSE QUICK STREAMING ENDPOINT (Brain 1 + 2 ONLY)
# Provides real-time queue position without LLM processing
# ---------------------------------------------------------
@app.route("/api/scan-quick-stream", methods=["POST"])
def scan_quick_stream():
    if "file" not in request.files:
        return jsonify({"status": "error", "message": "No file uploaded"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"status": "error", "message": "No file selected"}), 400

    if not file.filename.lower().endswith(".apk"):
        return jsonify({"status": "error", "message": "Only APK files are allowed"}), 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file.save(filepath)

    def generate():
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

            # === Brain 2: Dynamic Analysis (QUEUE-PROTECTED) ===
            yield _sse_event("phase", {"phase": "brain2", "message": "Running Brain 2: Dynamic Sandbox Detonation..."})
            task_id = emulator_queue.enqueue(filename)
            yield _sse_event("queue_task_id", {"task_id": task_id})

            t1 = time.time()
            got_turn = False
            for event in emulator_queue.wait_for_turn_stream(task_id, timeout=1800):
                if event is True:
                    got_turn = True
                    yield _sse_event("queue", {"position": 0, "estimated_wait_sec": 0, "message": "Sandbox acquired!"})
                    break
                elif event is False:
                    got_turn = False
                    break
                elif isinstance(event, int):
                    est_wait = int(event * emulator_queue.get_avg_processing_time())
                    yield _sse_event("queue", {
                        "position": event,
                        "estimated_wait_sec": est_wait,
                        "message": f"You are #{event} in sandbox queue. Estimated wait: ~{est_wait} sec"
                    })

            if not got_turn:
                yield _sse_event("queue_timeout", {"message": "Queue wait cancelled or timeout exceeded."})
                dynamic_score = 0.0
                time_dynamic = time.time() - t1
            else:
                try:
                    dynamic_result = run_dynamic_analysis(filepath)
                    dynamic_score = dynamic_result.get("dynamic_score", 0.0)
                    time_dynamic = time.time() - t1
                finally:
                    emulator_queue.release(task_id)

            yield _sse_event("brain2", {
                "dynamic_score": round(dynamic_score, 2),
                "time_sec": round(time_dynamic, 2),
            })

            time_total = time.time() - start_total
            print("\n" + "="*50)
            print("========== QUICK SCAN TIMING SUMMARY ==========")
            print("="*50)
            print(f"Brain 1 (Static Analysis):  {time_static:.2f} seconds")
            print(f"Brain 2 (Dynamic Analysis): {time_dynamic:.2f} seconds")
            print(f"Total Processing Time:      {time_total:.2f} seconds")
            print("="*50 + "\n")

            yield _sse_event("done", {
                "filename": filename,
                "timings": {
                    "static_analysis_sec": round(time_static, 2),
                    "dynamic_analysis_sec": round(time_dynamic, 2),
                    "llm_analysis_sec": 0,
                    "total_sec": round(time_total, 2),
                },
            })

        except Exception as e:
            print(f"[Backend Error] Quick stream scan failed: {e}")
            yield _sse_event("error", {"message": f"Analysis failed: {str(e)}"})

        finally:
            if os.path.exists(filepath):
                try:
                    os.remove(filepath)
                except Exception:
                    pass

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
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
    unique_id = str(uuid.uuid4())[:8]
    original_name = secure_filename(file.filename)
    filename = f"{unique_id}_{original_name}"
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file.save(filepath)

    try:
        start_total = time.time()
        
        # 3. Brain 1: Execute Real Static Analysis
        t0 = time.time()
        static_score, extracted_permissions = run_static_analysis(filepath)
        t1 = time.time()
        time_static = t1 - t0

        # 4. Brain 2: Execute Dynamic Analysis Blueprint (QUEUE-PROTECTED)
        t2 = time.time()
        task_id = emulator_queue.enqueue(filename)
        got_turn = emulator_queue.wait_for_turn(task_id, timeout=600)
        if got_turn:
            try:
                dynamic_result = run_dynamic_analysis(filepath)
                dynamic_score = dynamic_result.get("dynamic_score", 0.0)
            finally:
                emulator_queue.release(task_id)
        else:
            dynamic_score = 0.0
        t3 = time.time()
        time_dynamic = t3 - t2

        # 5. Brain 3: Execute LLM Threat Intelligence (SEMAPHORE-PROTECTED)
        t4 = time.time()
        task_id = llm_queue.enqueue(f"Legacy LLM {filename}")
        if llm_queue.wait_for_turn(task_id, timeout=300):
            try:
                llm_res = run_llm_analysis(filepath, static_score=static_score, dynamic_score=dynamic_score)
            finally:
                llm_queue.release(task_id)
        else:
            llm_res = {"summary": "[LLM busy or cancelled, please retry]", "prompt": "", "app_blueprint": {}}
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

    unique_id = str(uuid.uuid4())[:8]
    original_name = secure_filename(file.filename)
    filename = f"{unique_id}_{original_name}"
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(filepath)

    try:
        start_total = time.time()
        t0 = time.time()
        static_score, extracted_permissions = run_static_analysis(filepath)
        time_static = time.time() - t0

        # Dynamic Analysis (QUEUE-PROTECTED)
        t1 = time.time()
        task_id = emulator_queue.enqueue(filename)
        got_turn = emulator_queue.wait_for_turn(task_id, timeout=600)
        if got_turn:
            try:
                dynamic_result = run_dynamic_analysis(filepath)
                dynamic_score = dynamic_result.get('dynamic_score', 0.0)
            finally:
                emulator_queue.release(task_id)
        else:
            dynamic_score = 0.0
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
        print(f"[Debug] /api/lab-analyze 400 Error: 'file' not in request.files. Available keys: {list(request.files.keys())}")
        return jsonify({'status': 'error', 'message': 'No file uploaded'}), 400
    file = request.files['file']
    if file.filename == '' or not file.filename.lower().endswith('.apk'):
        print(f"[Debug] /api/lab-analyze 400 Error: Invalid filename. Got: '{file.filename}'")
        return jsonify({'status': 'error', 'message': 'Invalid APK file'}), 400

    unique_id = str(uuid.uuid4())[:8]
    original_name = secure_filename(file.filename)
    filename = f"{unique_id}_{original_name}"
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
                full_response = ''
                task_id = llm_queue.enqueue(f"Lab LLM {filename}")
                yield _sse_event("queue_task_id", {"task_id": task_id})
                
                llm_queue_acquired = False
                for result in llm_queue.wait_for_turn_stream(task_id, timeout=1800):
                    if result is True:
                        llm_queue_acquired = True
                        yield _sse_event("queue", {"position": 0, "estimated_wait_sec": 0, "message": "LLM acquired!"})
                        break
                    elif result is False:
                        break
                    else:
                        est_wait = int(result * llm_queue.get_avg_processing_time())
                        yield _sse_event("queue", {
                            "position": result,
                            "estimated_wait_sec": est_wait,
                            "message": f"You are #{result} in LLM queue. Estimated wait: ~{est_wait} sec"
                        })

                if llm_queue_acquired:
                    yield _sse_event('phase', {'phase': 'brain3_stream', 'message': 'Generating LLM analysis...'})
                    try:
                        for token in stream_ollama_tokens(prompt):
                            full_response += token
                            yield _sse_event('llm_token', {'token': token})
                    finally:
                        llm_queue.release(task_id)
                else:
                    full_response = '[LLM is busy with another request or cancelled. Please try again shortly.]'
                    yield _sse_event('llm_token', {'token': full_response})
                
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
            task_id = llm_queue.enqueue(f"Lab Chat {session_id}")
            if llm_queue.wait_for_turn(task_id, timeout=300):
                try:
                    for token in stream_ollama_chat(messages):
                        full_response += token
                        yield _sse_event('chat_token', {'token': token})
                finally:
                    llm_queue.release(task_id)
            else:
                full_response = '[LLM is busy with another request. Please try again shortly.]'
                yield _sse_event('chat_token', {'token': full_response})
            
            # Save the assistant response
            lab_sessions[session_id]['messages'].append({'role': 'assistant', 'content': full_response})
            yield _sse_event('chat_done', {})

        except Exception as e:
            yield _sse_event('error', {'message': f'Chat failed: {str(e)}'})

    return Response(generate(), mimetype='text/event-stream', headers={'Cache-Control': 'no-cache', 'Connection': 'keep-alive'})


# ---------------------------------------------------------
# GENERAL CHAT ENDPOINT (Home Page Chatbot)
# ---------------------------------------------------------
@app.route('/api/general-chat', methods=['POST'])
def general_chat():
    data = request.get_json()
    messages = data.get('messages')

    if not messages or not isinstance(messages, list):
        return jsonify({'status': 'error', 'message': 'Missing or invalid messages list'}), 400

    def generate():
        try:
            full_response = ''
            task_id = llm_queue.enqueue("General Chat")
            if llm_queue.wait_for_turn(task_id, timeout=300):
                try:
                    for token in stream_ollama_chat(messages):
                        full_response += token
                        yield _sse_event('chat_token', {'token': token})
                finally:
                    llm_queue.release(task_id)
            else:
                full_response = '[LLM is busy with another request. Please try again shortly.]'
                yield _sse_event('chat_token', {'token': full_response})
            
            yield _sse_event('chat_done', {})

        except Exception as e:
            yield _sse_event('error', {'message': f'Chat failed: {str(e)}'})

    return Response(generate(), mimetype='text/event-stream', headers={'Cache-Control': 'no-cache', 'Connection': 'keep-alive'})


# ---------------------------------------------------------
# QUEUE STATUS ENDPOINT (for Flutter queue position polling)
# ---------------------------------------------------------
@app.route("/api/queue-status", methods=["GET"])
def queue_status():
    return jsonify({
        "emulator": emulator_queue.get_queue_status(),
        "llm": llm_queue.get_queue_status(),
    }), 200


# ---------------------------------------------------------
# QUEUE CANCEL ENDPOINT (user cancels their place in queue)
# ---------------------------------------------------------
@app.route("/api/queue-cancel", methods=["POST"])
def queue_cancel():
    data = request.get_json()
    task_id = data.get("task_id") if data else None
    if not task_id:
        return jsonify({"status": "error", "message": "Missing task_id"}), 400

    cancelled = emulator_queue.cancel(task_id)
    if cancelled:
        return jsonify({"status": "ok", "message": "Task cancelled successfully"}), 200
    else:
        return jsonify({"status": "error", "message": "Task not found or already running"}), 404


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
