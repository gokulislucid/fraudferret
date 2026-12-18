"""Flask API + web UI for FraudFerret."""

import os

from flask import Flask, jsonify, render_template, request

from .detector import scan_email
from .models import EmailInput


def create_app() -> Flask:
    app = Flask(__name__)

    @app.after_request
    def add_cors_headers(resp):
        # The Chrome extension calls this API from mail.google.com.
        resp.headers["Access-Control-Allow-Origin"] = "*"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        return resp

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "fraudferret"})

    @app.post("/scan")
    def scan():
        data = request.get_json(silent=True) or {}
        email = EmailInput(
            sender_name=str(data.get("sender_name", ""))[:200],
            sender_email=str(data.get("sender_email", ""))[:320],
            subject=str(data.get("subject", ""))[:500],
            body=str(data.get("body", ""))[:200_000],
            html=str(data.get("html", ""))[:500_000],
            reply_to=str(data.get("reply_to", ""))[:320],
            attachments=[str(a)[:200] for a in (data.get("attachments") or [])][:20],
        )
        return jsonify(scan_email(email).to_dict())

    @app.route("/scan", methods=["OPTIONS"])
    def scan_preflight():
        return ("", 204)

    return app


def main():
    app = create_app()
    host = os.environ.get("FF_HOST", "127.0.0.1")
    port = int(os.environ.get("FF_PORT", "5000"))
    app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
