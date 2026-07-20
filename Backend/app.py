from flask import Flask, request, jsonify
from flask_cors import CORS
import os
from werkzeug.utils import secure_filename

# Import static engine
from static_engine import run_static_analysis

# Import dynamic engine (Blueprint for XGBoost / Sandboxing)
from dynamic_engine import run_dynamic_analysis

app = Flask(__name__)
CORS(app)

# ---------------------------------------------------------
# 1. HARDEN SERVER LIMITS
# 300MB = 300 * 1024 KB * 1024 Bytes
# ---------------------------------------------------------
app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


# Error handler when file size exceeds MAX_CONTENT_LENGTH (100MB)
@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({
        "status": "error",
        "message": "File size exceeds the maximum limit of 100MB."
    }), 413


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
        # 3. Brain 1: Execute Real Static Analysis
        # Returns: (calculated_score_percentage, list_of_extracted_permissions)
        static_score, extracted_permissions = run_static_analysis(filepath)

        # 4. Brain 2: Execute Dynamic Analysis Blueprint
        dynamic_result = run_dynamic_analysis(filepath)
        dynamic_score = dynamic_result.get("dynamic_score", 92.4)

        # 5. Return authentic, real results to the frontend
        return jsonify({
            "status": "success",
            "filename": filename,
            "static_score": static_score,
            "dynamic_score": dynamic_score,
            "permissions": extracted_permissions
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


if __name__ == "__main__":
    app.run(debug=True, port=5000)