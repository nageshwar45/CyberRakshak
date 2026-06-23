from flask import Flask, request, jsonify
from flask_cors import CORS
import os
from werkzeug.utils import secure_filename

app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

@app.route("/api/scan", methods=["POST"])
def scan_apk():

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

    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)

    file.save(filepath)

    # Temporary Mock Result
    static_score = 98.7
    dynamic_score = 92.4

    return jsonify({
        "status": "success",
        "filename": filename,
        "static_score": static_score,
        "dynamic_score": dynamic_score
    })

if __name__ == "__main__":
    app.run(debug=True, port=5000)