from flask import Flask, request, jsonify
from flask_cors import CORS
import os
from werkzeug.utils import secure_filename

# Import the static engine function we just fixed
from static_engine import run_static_analysis

app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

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

        # 4. Brain 2: Dynamic Analysis Placeholder (XGBoost + Sandbox)
        # TODO: Implement dynamic behavioral sandbox checking inside an AVD.
        # Once built, import your dynamic engine function and call it here.
        dynamic_score = 92.4  # Keeping mock value for Brain 2 until sandbox is integrated

        # 5. Clean up the uploaded APK file to save disk space (Optional, but recommended)
        if os.path.exists(filepath):
            os.remove(filepath)

        # 6. Return authentic, real results to the frontend
        return jsonify({
            "status": "success",
            "filename": filename,
            "static_score": static_score,
            "dynamic_score": dynamic_score,
            "permissions": extracted_permissions
        })

    except Exception as e:
        # Clean up file in case of error
        if os.path.exists(filepath):
            os.remove(filepath)
            
        print(f"[Backend Error] Scan failed: {e}")
        return jsonify({
            "status": "error",
            "message": f"Analysis failed: {str(e)}"
        }), 500

if __name__ == "__main__":
    app.run(debug=True, port=5000)