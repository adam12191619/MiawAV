import os
from flask import Flask, request, jsonify
from google import genai

app = Flask(__name__)
client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))

@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json() or {}
    file_name = data.get("file", "unknown")
    permissions = data.get("permissions", "none")

    prompt = f"""
    Analisis risiko malware Android secara singkat dan tegas (AMAN / MENCURIGAKAN / BAHAYA):
    File/Package: {file_name}
    Izin: {permissions}
    """

    resp = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt,
    )
    return jsonify({"verdict": resp.text})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
