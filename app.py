from flask import Flask, render_template, request, jsonify
from scanner.core import run_scan
import uuid

app = Flask(__name__)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json()
    target_url = data.get("url", "").strip()

    if not target_url:
        return jsonify({"error": "No URL provided"}), 400

    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    scan_id = str(uuid.uuid4())[:8]
    results = run_scan(target_url, scan_id)
    return jsonify(results)

if __name__ == "__main__":
    app.run(debug=True, port=5000)
