# app.py
from flask import Flask, jsonify, render_template, request
from analyzer import MAX_CODE_BYTES, SAMPLE_SECURE_CODE, SAMPLE_VULNERABLE_CODE, analyze_python_code

app = Flask(__name__)


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/samples")
def samples():
    return jsonify({
        "vulnerable": SAMPLE_VULNERABLE_CODE,
        "secure": SAMPLE_SECURE_CODE,
    })


@app.post("/api/scan")
def scan():
    if request.content_type and "multipart/form-data" in request.content_type:
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            return jsonify({"ok": False, "error": "No Python file selected.", "findings": []})
        raw = uploaded.read(MAX_CODE_BYTES + 1)
        if len(raw) > MAX_CODE_BYTES:
            return jsonify({"ok": False, "error": "Uploaded file exceeds 250 KB limit.", "findings": []})
        code = raw.decode("utf-8", errors="replace")
        return jsonify(analyze_python_code(code))

    payload = request.get_json(silent=True) or {}
    code = payload.get("code", "")
    return jsonify(analyze_python_code(code))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, threaded=True, debug=False)