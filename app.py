"""Coaching & Tuition Growth OS: Flask backend for Render.com.

Serves the single-page owner dashboard and exposes POST /api/send-bulk-notice.
  - Live mode (api_url + api_token supplied): sends each notice through an
    UltraMsg-compatible WhatsApp chat endpoint, with a 0.5 s pause per message.
  - Demo mode (either field empty): simulates delivery with realistic logs and
    makes no network calls, so no API credits are used.
"""
import os
import re
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, request, send_from_directory

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB request cap

MAX_RECIPIENTS = int(os.environ.get("MAX_RECIPIENTS", "500"))
MAX_MESSAGE_CHARS = 4000
LIVE_DELAY_SECONDS = float(os.environ.get("LIVE_DELAY_SECONDS", "0.5"))  # rate-limit protection
DEMO_DELAY_SECONDS = 0.15          # short pause so demo logs stream realistically
REQUEST_TIMEOUT_SECONDS = 15       # per provider call
# Only these hosts may receive the API token (prevents the server being used to call arbitrary URLs).
ALLOWED_WA_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("ALLOWED_WA_HOSTS", "api.ultramsg.com").split(",")
    if h.strip()
}
PHONE_RE = re.compile(r"^91[6-9]\d{9}$")  # Indian mobile numbers


def normalize_phone(raw):
    """Return a 12-digit number with the 91 country prefix, or None if invalid."""
    digits = re.sub(r"\D", "", str(raw or ""))
    if len(digits) == 10:
        digits = "91" + digits
    elif len(digits) == 11 and digits.startswith("0"):
        digits = "91" + digits[1:]
    elif len(digits) == 13 and digits.startswith("091"):
        digits = digits[1:]
    return digits if PHONE_RE.match(digits) else None


def is_allowed_api_url(url):
    """The API URL must be https, point at an allowed host, and carry no credentials."""
    try:
        parts = urlparse(url)
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and bool(parts.hostname)
        and parts.hostname.lower() in ALLOWED_WA_HOSTS
        and not parts.username
        and not parts.password
    )


def clean_text(value, limit):
    return str(value or "").strip()[:limit]


def personalize(template, student, parent):
    return template.replace("{student_name}", student).replace("{parent_name}", parent)


def send_live(api_url, api_token, phone, text):
    """Send one WhatsApp message through the provider. Returns (ok, detail)."""
    try:
        resp = requests.post(
            api_url,
            data={"token": api_token, "to": "+" + phone, "body": text},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        return False, f"Network error ({exc.__class__.__name__})"

    try:
        body = resp.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}

    rejected = (
        resp.status_code != 200
        or bool(body.get("error"))
        or str(body.get("sent", "true")).lower() == "false"
    )
    if rejected:
        detail = body.get("error") or body.get("message") or f"HTTP {resp.status_code}"
        return False, str(detail)[:200]
    return True, str(body.get("id") or "accepted")[:100]


def simulate_send():
    """Demo Mode: no network call and no credits used."""
    return True, "DEMO-" + secrets.token_hex(4).upper()


@app.post("/api/send-bulk-notice")
def send_bulk_notice():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Invalid JSON body."), 400

    api_url = clean_text(data.get("api_url"), 500)
    api_token = clean_text(data.get("api_token"), 300)
    message = clean_text(data.get("message"), MAX_MESSAGE_CHARS)
    recipients = data.get("recipients")

    if not message:
        return jsonify(error="Notice message is empty."), 400
    if not isinstance(recipients, list) or not recipients:
        return jsonify(error="No recipients provided."), 400
    if len(recipients) > MAX_RECIPIENTS:
        return jsonify(error=f"Maximum {MAX_RECIPIENTS} recipients per send."), 400

    live = bool(api_url and api_token)
    if live and not is_allowed_api_url(api_url):
        allowed = ", ".join(sorted(ALLOWED_WA_HOSTS))
        return jsonify(error=f"API URL must be an https endpoint on: {allowed}."), 400

    delay = LIVE_DELAY_SECONDS if live else DEMO_DELAY_SECONDS
    total = len(recipients)
    logs, sent, failed = [], 0, 0

    for idx, item in enumerate(recipients):
        r = item if isinstance(item, dict) else {}
        student = clean_text(r.get("student_name"), 80) or "Student"
        parent = clean_text(r.get("parent_name"), 80) or "Parent"
        raw_phone = clean_text(r.get("phone"), 40)
        phone = normalize_phone(raw_phone)

        entry = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "student_name": student,
            "parent_name": parent,
            "phone": ("+" + phone) if phone else raw_phone,
        }

        if phone is None:
            ok, detail = False, "Invalid Indian mobile number"
        else:
            text = personalize(message, student, parent)
            ok, detail = send_live(api_url, api_token, phone, text) if live else simulate_send()
            if idx < total - 1:
                time.sleep(delay)

        if ok:
            sent += 1
            entry.update(status="sent" if live else "delivered", detail=detail)
        else:
            failed += 1
            entry.update(status="failed", detail=detail)
        logs.append(entry)

    return jsonify(
        mode="live" if live else "demo",
        total=total,
        sent_count=sent,
        failed_count=failed,
        logs=logs,
    )


@app.get("/health")
def health():
    return jsonify(status="ok", time=datetime.now(timezone.utc).isoformat())


@app.get("/")
def index():
    resp = send_from_directory(TEMPLATE_DIR, "index.html")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "same-origin"
    if request.path.startswith("/api"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(413)
def request_too_large(_err):
    return jsonify(error="Request too large."), 413


@app.errorhandler(404)
def not_found(_err):
    if request.path.startswith("/api"):
        return jsonify(error="Not found."), 404
    return "Not found", 404


@app.errorhandler(405)
def method_not_allowed(_err):
    return jsonify(error="Method not allowed."), 405


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
