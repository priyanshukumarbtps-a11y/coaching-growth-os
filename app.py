"""GurukulX - Smart Institute Management Suite. Multi-tenant Flask SaaS for Render.com.

Page routes
  GET  /                              owner application (sign up, login, dashboard)
  GET  /super-admin                   operator console (not linked from the owner app)
  GET  /health                        health probe
  GET  /manifest.json                 PWA manifest (installable on Android Chrome)
  GET  /sw.js                         service worker
  GET  /icon-192.png, /icon-512.png   generated GX monogram icons (zlib + struct, no Pillow)

API routes (JSON, used by templates/index.html)
  GET    /api/me
  POST   /api/send-otp                        body: {"email"}
  POST   /api/signup                          body: {institute_name, owner_name, email, mobile, password, otp}
  POST   /api/login                           body: {mobile, password}
  POST   /api/logout
  GET    /api/dashboard?date=YYYY-MM-DD
  POST   /api/batches
  PUT    /api/batches/<id>
  DELETE /api/batches/<id>
  POST   /api/students
  PUT    /api/students/<id>
  DELETE /api/students/<id>
  POST   /api/fees/collect
  PUT    /api/fees/<id>
  DELETE /api/fees/<id>
  POST   /api/attendance
  POST   /api/attendance/bulk
  POST   /api/send-bulk-notice                body: {"batch_id": "all" | <id>, "message": "..."}
  POST   /api/tests
  DELETE /api/tests/<id>
  PUT    /api/settings                        body: {name, address, tagline, phone, wa_url, wa_token, clear_wa}
  POST   /api/admin/login
  POST   /api/admin/logout
  GET    /api/admin/coachings
  POST   /api/admin/coaching/<id>/action      body: {"action": "renew|suspend|activate|delete"}

WhatsApp credentials are stored per coaching in the wa_url and wa_token columns (the
"whatsapp_api_url" and "whatsapp_api_token" settings). The provider is chosen from the URL:
a URL containing "wasenderapi" uses WasenderAPI, anything else uses the UltraMsg/standard format.
"""
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import struct
import time
import zlib
from datetime import date, datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse

import requests
from flask import Flask, Response, g, jsonify, render_template, request, session
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from zoneinfo import ZoneInfo
    IST = ZoneInfo("Asia/Kolkata")
except Exception:  # pragma: no cover - minimal Python builds without zoneinfo
    IST = timezone(timedelta(hours=5, minutes=30))


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
APP_TITLE = "GurukulX"
TRIAL_DAYS = 30
CATEGORIES = ["School", "11th-12th", "College", "Competitive"]
STREAMS = ["Science PCM", "Science PCB", "Commerce", "Arts", "General"]
MODES = ("Cash", "UPI")
ATT_STATUSES = ("P", "A", "L")
ADMIN_ACTIONS = ("renew", "suspend", "activate", "delete")

# WhatsApp broadcast settings
MAX_RECIPIENTS = int(os.environ.get("MAX_RECIPIENTS", "500"))
MAX_MESSAGE_CHARS = 4000
SEND_TIMEOUT = 10          # seconds per provider request
SEND_DELAY = 0.3           # seconds between messages (rate-limit protection)
# Hosts allowed to receive the owner's API token. Subdomains of these hosts are allowed too.
ALLOWED_WA_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("ALLOWED_WA_HOSTS", "api.ultramsg.com,wasenderapi.com").split(",")
    if h.strip()
}
NO_CREDENTIALS_MESSAGE = (
    "Add your WhatsApp API URL and token in Settings to send this notice automatically. "
    "Until then, copy the notice below and paste it into your WhatsApp group or parent broadcast list."
)

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin1234")
MOBILE_RE = re.compile(r"^[6-9]\d{9}$")
PHONE_RE = re.compile(r"^91[6-9]\d{9}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$")
OTP_RE = re.compile(r"^\d{6}$")

# Email OTP through the Brevo v3 HTTP API (free tier, no SMTP needed)
BREVO_API_URL = "https://api.brevo.com/v3/smtp/email"
BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "").strip()
SENDER_EMAIL = os.environ.get("SENDER_EMAIL", "").strip()
SENDER_NAME = os.environ.get("SENDER_NAME", "GurukulX").strip() or "GurukulX"
# When true (default), a failed or unconfigured email still returns the OTP so Sign Up is never blocked.
OTP_FALLBACK_ENABLED = os.environ.get("OTP_FALLBACK_ENABLED", "1") == "1"
OTP_TTL_MINUTES = 10
OTP_RESEND_SECONDS = 60
OTP_MAX_ATTEMPTS = 5

CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; "
    "manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


def database_url():
    url = os.environ.get("DATABASE_URL", "").strip()
    if not url:
        return "sqlite:///coaching.db"
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    return url


SECRET = os.environ.get("SECRET_KEY", "").strip()
if not SECRET:
    SECRET = secrets.token_hex(32)
    print("WARNING: SECRET_KEY is not set. Sessions reset on restart and differ between workers. Set SECRET_KEY on Render.")

app = Flask(__name__)
app.config.update(
    SQLALCHEMY_DATABASE_URI=database_url(),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True, "pool_recycle": 280},
    SECRET_KEY=SECRET,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=14),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
db = SQLAlchemy(app)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
class ApiError(Exception):
    def __init__(self, message, code=400, **extra):
        super().__init__(message)
        self.message = message
        self.code = code
        self.extra = extra


def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def today():
    return datetime.now(IST).date()


def month_of(d):
    return d.strftime("%Y-%m")


def parse_date(value, fallback=None):
    try:
        return date.fromisoformat(str(value)[:10])
    except (TypeError, ValueError):
        return fallback


def clean(value, limit=200):
    return str(value if value is not None else "").strip()[:limit]


def clean_email(value):
    return clean(value, 160).lower()


def to_int(value, default=0):
    try:
        return int(round(float(value)))
    except (TypeError, ValueError):
        return default


def to_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def norm_mobile(value):
    d = re.sub(r"\D", "", str(value or ""))
    if len(d) == 12 and d.startswith("91"):
        d = d[2:]
    elif len(d) == 11 and d.startswith("0"):
        d = d[1:]
    return d


def body():
    data = request.get_json(silent=True)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ApiError("Invalid request body.")
    return data


def host_allowed(host):
    host = (host or "").lower()
    return any(host == h or host.endswith("." + h) for h in ALLOWED_WA_HOSTS)


def is_allowed_api_url(url):
    try:
        p = urlparse(url)
    except ValueError:
        return False
    return (
        p.scheme == "https"
        and bool(p.hostname)
        and host_allowed(p.hostname)
        and not p.username
        and not p.password
    )


def remark_for(pct):
    if pct >= 85:
        return "Outstanding - keep up the brilliant work!"
    if pct >= 70:
        return "Excellent progress"
    if pct >= 50:
        return "Good effort - aim higher next time"
    return "Needs focused support - let's work on it together"


def student_status(fee, paid, due_day, t):
    if fee <= 0 or paid >= fee:
        return "paid"
    return "overdue" if t.day > (due_day or 5) else "pending"


def make_receipt(p):
    return f"RCP-{p.pay_date:%Y%m%d}-{p.id:05d}"


def lock_reason(c):
    if c.status == "suspended":
        return "suspended"
    if c.expiry_date < today():
        return "expired"
    return ""


def login_session(c):
    session.clear()
    session.permanent = True
    session["cid"] = c.id


def owned(model, oid):
    obj = db.session.get(model, oid) if oid else None
    if obj is None or obj.coaching_id != g.coaching.id:
        raise ApiError("Record not found.", 404)
    return obj


# ---------------------------------------------------------------------------
# Email OTP (Brevo HTTP API with a never-block fallback)
# ---------------------------------------------------------------------------
def otp_digest(email, code):
    """Keyed hash of the code. Codes are never stored in plain text."""
    return hmac.new(SECRET.encode("utf-8"), f"{email}:{code}".encode("utf-8"), hashlib.sha256).hexdigest()


def otp_email_html(code):
    return f"""<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#070A12;font-family:Arial,Helvetica,sans-serif;color:#EEF0F5;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#070A12;padding:32px 12px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#0F1524;border:1px solid rgba(212,175,55,0.35);border-radius:20px;">
<tr><td style="padding:34px 32px 8px;text-align:center;">
<div style="font-family:Georgia,'Times New Roman',serif;font-size:28px;font-weight:700;letter-spacing:0.08em;color:#D4AF37;">GurukulX</div>
<div style="margin-top:6px;font-size:11px;letter-spacing:0.24em;text-transform:uppercase;color:#B9A35A;">Smart Institute Management Suite</div>
</td></tr>
<tr><td style="padding:24px 32px 4px;text-align:center;">
<div style="font-size:15px;color:#C9CED9;line-height:1.6;">Use this one-time code to verify your email and create your institute account.</div>
<div style="margin:22px auto 6px;display:inline-block;padding:16px 28px;border:1px solid rgba(212,175,55,0.5);border-radius:14px;background:#131B2E;font-size:34px;font-weight:700;letter-spacing:0.42em;color:#F3D06B;">{code}</div>
<div style="margin-top:14px;font-size:13px;color:#8B93A7;">Valid for 10 minutes. Never share this code with anyone.</div>
</td></tr>
<tr><td style="padding:18px 32px 32px;text-align:center;font-size:12px;color:#6F6A55;line-height:1.6;">If you did not request this code, you can safely ignore this email.</td></tr>
</table>
<div style="margin-top:18px;font-size:11px;letter-spacing:0.16em;text-transform:uppercase;color:#6F6A55;">GurukulX &bull; Smart Institute Management Suite</div>
</td></tr>
</table>
</body></html>"""


def send_otp_via_brevo(to_addr, code):
    """Sends the OTP through Brevo. Returns True only when Brevo accepts the message. Never raises."""
    if not BREVO_API_KEY or not SENDER_EMAIL:
        return False
    payload = {
        "sender": {"name": SENDER_NAME, "email": SENDER_EMAIL},
        "to": [{"email": to_addr}],
        "subject": f"{code} is your GurukulX verification code",
        "htmlContent": otp_email_html(code),
        "textContent": (
            f"Your GurukulX verification code is {code}. It is valid for 10 minutes. "
            "If you did not request this code, you can ignore this email."
        ),
    }
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "api-key": BREVO_API_KEY,
    }
    try:
        resp = requests.post(BREVO_API_URL, json=payload, headers=headers, timeout=SEND_TIMEOUT + 5)
    except requests.RequestException as exc:
        app.logger.warning("Brevo request failed: %s", exc.__class__.__name__)
        return False
    if resp.status_code in (200, 201, 202):
        return True
    app.logger.warning("Brevo rejected OTP email: HTTP %s %s", resp.status_code, resp.text[:200])
    return False


def verify_otp(email, code):
    """Checks the newest code for this email. Commits attempt counters before raising, so they persist."""
    row = EmailOtp.query.filter_by(email=email).order_by(EmailOtp.id.desc()).first()
    if row is None:
        raise ApiError("Request a verification code first.")
    if row.expires_at < now_utc():
        db.session.delete(row)
        db.session.commit()
        raise ApiError("This code has expired. Request a new one.")
    if row.attempts >= OTP_MAX_ATTEMPTS:
        raise ApiError("Too many incorrect attempts. Request a new code.", 429)
    if not hmac.compare_digest(row.code_hash, otp_digest(email, code)):
        row.attempts += 1
        db.session.commit()
        raise ApiError("Incorrect verification code.")
    EmailOtp.query.filter_by(email=email).delete(synchronize_session=False)


# ---------------------------------------------------------------------------
# Models (multi-tenant: every row carries coaching_id)
# ---------------------------------------------------------------------------
class Coaching(db.Model):
    __tablename__ = "coachings"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    owner_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(160), nullable=True, index=True)
    mobile = db.Column(db.String(10), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    address = db.Column(db.String(255), nullable=False, default="")
    tagline = db.Column(db.String(160), nullable=False, default="")
    phone = db.Column(db.String(30), nullable=False, default="")
    accent = db.Column(db.String(16), nullable=False, default="gold")
    status = db.Column(db.String(16), nullable=False, default="active")
    expiry_date = db.Column(db.Date, nullable=False)
    # Legacy column kept so existing databases remain valid. Unused.
    is_demo = db.Column(db.Boolean, nullable=False, default=False)
    # Owner's WhatsApp API settings: the "whatsapp_api_url" and "whatsapp_api_token" values.
    wa_url = db.Column(db.String(500), nullable=False, default="")
    wa_token = db.Column(db.String(300), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=now_utc)


class EmailOtp(db.Model):
    __tablename__ = "email_otps"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(160), nullable=False, index=True)
    code_hash = db.Column(db.String(64), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, nullable=False, default=now_utc)


class Batch(db.Model):
    __tablename__ = "batches"
    id = db.Column(db.Integer, primary_key=True)
    coaching_id = db.Column(db.Integer, db.ForeignKey("coachings.id"), nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    category = db.Column(db.String(30), nullable=False)
    cls = db.Column(db.String(60), nullable=False, default="")
    stream = db.Column(db.String(30), nullable=False, default="General")
    timing = db.Column(db.String(60), nullable=False, default="")
    fee = db.Column(db.Integer, nullable=False, default=0)


class Student(db.Model):
    __tablename__ = "students"
    id = db.Column(db.Integer, primary_key=True)
    coaching_id = db.Column(db.Integer, db.ForeignKey("coachings.id"), nullable=False, index=True)
    batch_id = db.Column(db.Integer, db.ForeignKey("batches.id"), nullable=True, index=True)
    name = db.Column(db.String(120), nullable=False)
    roll = db.Column(db.String(30), nullable=False, default="")
    parent_name = db.Column(db.String(120), nullable=False, default="")
    parent_wa = db.Column(db.String(10), nullable=False, default="")
    school = db.Column(db.String(160), nullable=False, default="")
    fee = db.Column(db.Integer, nullable=False, default=0)
    due_day = db.Column(db.Integer, nullable=False, default=5)
    created_at = db.Column(db.DateTime, nullable=False, default=now_utc)


class Payment(db.Model):
    __tablename__ = "payments"
    id = db.Column(db.Integer, primary_key=True)
    coaching_id = db.Column(db.Integer, db.ForeignKey("coachings.id"), nullable=False, index=True)
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False, index=True)
    amount = db.Column(db.Integer, nullable=False)
    mode = db.Column(db.String(8), nullable=False)
    pay_date = db.Column(db.Date, nullable=False)
    month = db.Column(db.String(7), nullable=False, index=True)
    remark = db.Column(db.String(160), nullable=False, default="")
    receipt_no = db.Column(db.String(40), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=now_utc)


class Attendance(db.Model):
    __tablename__ = "attendance"
    __table_args__ = (db.UniqueConstraint("student_id", "day", name="uq_attendance_student_day"),)
    id = db.Column(db.Integer, primary_key=True)
    coaching_id = db.Column(db.Integer, db.ForeignKey("coachings.id"), nullable=False, index=True)
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False, index=True)
    day = db.Column(db.Date, nullable=False, index=True)
    status = db.Column(db.String(1), nullable=False)


class Test(db.Model):
    __tablename__ = "tests"
    id = db.Column(db.Integer, primary_key=True)
    coaching_id = db.Column(db.Integer, db.ForeignKey("coachings.id"), nullable=False, index=True)
    batch_id = db.Column(db.Integer, db.ForeignKey("batches.id"), nullable=True, index=True)
    name = db.Column(db.String(120), nullable=False)
    max_marks = db.Column(db.Float, nullable=False)
    test_date = db.Column(db.Date, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=now_utc)


class TestScore(db.Model):
    __tablename__ = "test_scores"
    __table_args__ = (db.UniqueConstraint("test_id", "student_id", name="uq_score_test_student"),)
    id = db.Column(db.Integer, primary_key=True)
    test_id = db.Column(db.Integer, db.ForeignKey("tests.id"), nullable=False, index=True)
    student_id = db.Column(db.Integer, db.ForeignKey("students.id"), nullable=False, index=True)
    marks = db.Column(db.Float, nullable=False)


# ---------------------------------------------------------------------------
# Explicit cascading deletes (work on SQLite and PostgreSQL alike)
# ---------------------------------------------------------------------------
def delete_student(s):
    TestScore.query.filter_by(student_id=s.id).delete(synchronize_session=False)
    Attendance.query.filter_by(student_id=s.id).delete(synchronize_session=False)
    Payment.query.filter_by(student_id=s.id).delete(synchronize_session=False)
    db.session.delete(s)
    db.session.commit()


def delete_batch(b):
    Student.query.filter_by(batch_id=b.id).update({"batch_id": None}, synchronize_session=False)
    Test.query.filter_by(batch_id=b.id).update({"batch_id": None}, synchronize_session=False)
    db.session.delete(b)
    db.session.commit()


def purge_coaching(c):
    cid = c.id
    for t in Test.query.filter_by(coaching_id=cid).all():
        TestScore.query.filter_by(test_id=t.id).delete(synchronize_session=False)
    Test.query.filter_by(coaching_id=cid).delete(synchronize_session=False)
    Attendance.query.filter_by(coaching_id=cid).delete(synchronize_session=False)
    Payment.query.filter_by(coaching_id=cid).delete(synchronize_session=False)
    Student.query.filter_by(coaching_id=cid).delete(synchronize_session=False)
    Batch.query.filter_by(coaching_id=cid).delete(synchronize_session=False)
    db.session.delete(c)
    db.session.commit()


# ---------------------------------------------------------------------------
# Serialisers and dashboard state
# ---------------------------------------------------------------------------
def coaching_summary(c):
    return {
        "id": c.id,
        "name": c.name,
        "owner_name": c.owner_name,
        "email": c.email or "",
        "mobile": c.mobile,
        "address": c.address or "",
        "tagline": c.tagline or "",
        "phone": c.phone or "",
        "status": c.status,
        "expiry_date": c.expiry_date.isoformat(),
        "expired": c.expiry_date < today(),
        "lock": lock_reason(c),
        "wa_url": c.wa_url or "",
        "wa_token_set": bool(c.wa_token),
        "wa_provider": wa_provider(c.wa_url or ""),
    }


def batch_json(b, count):
    return {
        "id": b.id,
        "name": b.name,
        "category": b.category,
        "cls": b.cls,
        "stream": b.stream,
        "timing": b.timing,
        "fee": b.fee,
        "student_count": count,
    }


def payment_json(p):
    return {
        "id": p.id,
        "student_id": p.student_id,
        "amount": p.amount,
        "mode": p.mode,
        "date": p.pay_date.isoformat(),
        "remark": p.remark or "",
        "receipt_no": p.receipt_no or "",
    }


def build_dashboard(c, day):
    t = today()
    month = month_of(t)
    batches = Batch.query.filter_by(coaching_id=c.id).order_by(Batch.id).all()
    batch_map = {b.id: b for b in batches}
    students = Student.query.filter_by(coaching_id=c.id).order_by(Student.id).all()
    pays = Payment.query.filter_by(coaching_id=c.id, month=month).order_by(Payment.id).all()

    by_student = {}
    for p in pays:
        by_student.setdefault(p.student_id, []).append(p)

    counts = {}
    rows = []
    collected = 0
    pending = 0
    overdue = 0
    for s in students:
        if s.batch_id:
            counts[s.batch_id] = counts.get(s.batch_id, 0) + 1
        plist = by_student.get(s.id, [])
        paid = sum(p.amount for p in plist)
        collected += paid
        balance = max(0, s.fee - paid)
        pending += balance
        status = student_status(s.fee, paid, s.due_day, t)
        if status == "overdue":
            overdue += 1
        rows.append({
            "id": s.id,
            "name": s.name,
            "roll": s.roll,
            "parent_name": s.parent_name,
            "parent_wa": s.parent_wa,
            "batch_id": s.batch_id,
            "school": s.school,
            "fee": s.fee,
            "due_day": s.due_day,
            "paid": paid,
            "balance": balance,
            "status": status,
            "last_payment": payment_json(plist[-1]) if plist else None,
        })

    att_day = {a.student_id: a.status for a in Attendance.query.filter_by(coaching_id=c.id, day=day).all()}
    today_rows = Attendance.query.filter_by(coaching_id=c.id, day=t).all()
    marked = len(today_rows)
    present = sum(1 for a in today_rows if a.status in ("P", "L"))
    pct = round(present * 100 / marked) if marked else None

    name_map = {s.id: s for s in students}
    tests_out = []
    for tt in Test.query.filter_by(coaching_id=c.id).order_by(Test.test_date.desc(), Test.id.desc()).all():
        trows = []
        for sc in TestScore.query.filter_by(test_id=tt.id).all():
            s = name_map.get(sc.student_id)
            if not s:
                continue
            pct_s = round(sc.marks * 100.0 / tt.max_marks, 1) if tt.max_marks else 0.0
            trows.append({
                "student_id": s.id,
                "student_name": s.name,
                "parent_name": s.parent_name,
                "parent_wa": s.parent_wa,
                "marks": sc.marks,
                "pct": pct_s,
                "remark": remark_for(pct_s),
            })
        trows.sort(key=lambda r: -r["marks"])
        rank, prev = 0, None
        for i, r in enumerate(trows):
            if r["marks"] != prev:
                rank, prev = i + 1, r["marks"]
            r["rank"] = rank
        b = batch_map.get(tt.batch_id)
        tests_out.append({
            "id": tt.id,
            "name": tt.name,
            "batch_id": tt.batch_id,
            "batch_name": b.name if b else "Unassigned",
            "max_marks": tt.max_marks,
            "test_date": tt.test_date.isoformat(),
            "total": len(trows),
            "rows": trows,
        })

    return {
        "coaching": coaching_summary(c),
        "today": t.isoformat(),
        "date": day.isoformat(),
        "month": month,
        "batches": [batch_json(b, counts.get(b.id, 0)) for b in batches],
        "students": rows,
        "payments": [payment_json(p) for p in pays],
        "attendance": att_day,
        "tests": tests_out,
        "stats": {
            "students": len(students),
            "attendance_pct": pct,
            "collected": collected,
            "pending": pending,
            "overdue": overdue,
        },
    }


# ---------------------------------------------------------------------------
# Auth decorators
# ---------------------------------------------------------------------------
def owner_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        cid = session.get("cid")
        c = db.session.get(Coaching, cid) if cid else None
        if c is None:
            return jsonify(error="Please log in.", logged_in=False), 401
        reason = lock_reason(c)
        if reason:
            return jsonify(error="Subscription locked.", locked=True, reason=reason), 403
        g.coaching = c
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return jsonify(error="Operator sign-in required.", admin_required=True), 401
        return fn(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Errors and security headers
# ---------------------------------------------------------------------------
@app.errorhandler(ApiError)
def handle_api_error(err):
    db.session.rollback()
    return jsonify(error=err.message, **err.extra), err.code


@app.errorhandler(Exception)
def handle_any_error(err):
    if isinstance(err, HTTPException):
        if request.path.startswith("/api/"):
            if err.code == 404:
                msg = f"No API route matches {request.method} {request.path}."
            elif err.code == 405:
                msg = f"{request.method} is not allowed on {request.path}."
            else:
                msg = err.description or err.name
            return jsonify(error=msg), err.code
        return err.get_response()
    db.session.rollback()
    app.logger.exception("Unhandled error")
    if request.path.startswith("/api/"):
        return jsonify(error="Something went wrong. Please try again."), 500
    return "Internal error", 500


@app.after_request
def secure_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    elif resp.mimetype == "text/html":
        resp.headers["Cache-Control"] = "no-cache"
        resp.headers["Content-Security-Policy"] = CSP
    return resp


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html", admin=False, app_title=APP_TITLE)


@app.get("/super-admin")
def super_admin():
    return render_template("index.html", admin=True, app_title=APP_TITLE)


@app.get("/health")
def health():
    return jsonify(status="ok", time=now_utc().isoformat() + "Z")


# ---------------------------------------------------------------------------
# PWA: manifest, service worker, generated GX icons
# ---------------------------------------------------------------------------
@app.get("/manifest.json")
def manifest():
    data = {
        "name": APP_TITLE,
        "short_name": APP_TITLE,
        "description": "GurukulX - Smart Institute Management Suite.",
        "start_url": "/",
        "scope": "/",
        "id": "/",
        "display": "standalone",
        "orientation": "portrait",
        "background_color": "#070A12",
        "theme_color": "#070A12",
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
        ],
    }
    return Response(json.dumps(data), mimetype="application/manifest+json")


SW_JS = r"""
const CACHE = 'gurukulx-shell-v5';
const SHELL = ['/', '/manifest.json', '/icon-192.png', '/icon-512.png'];
self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});
self.addEventListener('fetch', (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return;
  e.respondWith(
    fetch(req)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(req, copy));
        }
        return res;
      })
      .catch(() => caches.match(req).then((hit) => hit || caches.match('/')))
  );
});
"""


@app.get("/sw.js")
def service_worker():
    return Response(
        SW_JS,
        mimetype="application/javascript",
        headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"},
    )


_ICON_CACHE = {}
_OBSIDIAN = (11, 15, 25)            # #0B0F19 background
_GOLD_LIGHT = (243, 208, 107)       # #F3D06B
_GOLD = (212, 175, 55)              # #D4AF37
_GOLD_DEEP = (170, 130, 32)         # #AA8220


def _gold_row(v):
    """Champagne gradient that runs top (light) to bottom (deep)."""
    if v < 0.5:
        a, b, t = _GOLD_LIGHT, _GOLD, v / 0.5
    else:
        a, b, t = _GOLD, _GOLD_DEEP, (v - 0.5) / 0.5
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(3))


def _in_letter_g(u, v):
    cx, cy, r_out, r_in = 0.335, 0.5, 0.165, 0.095
    du, dv = u - cx, v - cy
    d = math.hypot(du, dv)
    if d < r_in or d > r_out:
        # crossbar of the G sits on the inner right edge
        return abs(v - cy) <= 0.034 and 0.0 <= du <= r_out
    angle = math.atan2(-dv, du)  # y axis points up for the angle
    if 0.12 <= angle <= 0.85:    # the upper-right opening of the G
        return False
    return True


def _in_letter_x(u, v):
    xc, yc, half, thick = 0.665, 0.5, 0.11, 0.038
    du, dv = u - xc, v - yc
    if abs(du) > half or abs(dv) > half:
        return False
    limit = thick * math.sqrt(2)
    return abs(du - dv) <= limit or abs(du + dv) <= limit


def icon_png(size):
    if size in _ICON_CACHE:
        return _ICON_CACHE[size]
    rows = bytearray()
    for y in range(size):
        rows.append(0)
        v = (y + 0.5) / size
        gold = _gold_row(v)
        for x in range(size):
            u = (x + 0.5) / size
            r = max(abs(u - 0.5), abs(v - 0.5))   # square distance from the centre
            if 0.44 <= r <= 0.47 or 0.40 <= r <= 0.415:
                color = gold                       # double golden frame
            elif _in_letter_g(u, v) or _in_letter_x(u, v):
                color = gold                       # GX monogram
            else:
                color = _OBSIDIAN
            rows.extend(color)
    data = _png_bytes(size, rows)
    _ICON_CACHE[size] = data
    return data


def _png_bytes(size, rows):
    def chunk(tag, data):
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )
    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(bytes(rows), 9))
        + chunk(b"IEND", b"")
    )


@app.get("/icon-<int:size>.png")
def app_icon(size):
    if size not in (192, 512):
        return jsonify(error="Not found."), 404
    return Response(icon_png(size), mimetype="image/png", headers={"Cache-Control": "public, max-age=86400"})


# ---------------------------------------------------------------------------
# Owner authentication and session
# ---------------------------------------------------------------------------
@app.get("/api/me")
def api_me():
    cid = session.get("cid")
    c = db.session.get(Coaching, cid) if cid else None
    if c is None:
        return jsonify(logged_in=False, coaching=None, locked=False, reason="")
    reason = lock_reason(c)
    return jsonify(logged_in=True, coaching=coaching_summary(c), locked=bool(reason), reason=reason)


@app.post("/api/send-otp")
def api_send_otp():
    d = body()
    email = clean_email(d.get("email"))
    if not EMAIL_RE.match(email):
        raise ApiError("Enter a valid email address.")
    if Coaching.query.filter_by(email=email).first():
        raise ApiError("This email is already registered. Please log in.", 409)

    latest = EmailOtp.query.filter_by(email=email).order_by(EmailOtp.id.desc()).first()
    if latest is not None:
        elapsed = (now_utc() - latest.created_at).total_seconds()
        if elapsed < OTP_RESEND_SECONDS:
            wait = OTP_RESEND_SECONDS - int(elapsed)
            raise ApiError(f"Please wait {wait} seconds before requesting another code.", 429)

    code = f"{secrets.randbelow(1000000):06d}"
    sent = send_otp_via_brevo(email, code)

    # The code is always stored, so verification works whether or not the email arrived.
    EmailOtp.query.filter_by(email=email).delete(synchronize_session=False)
    db.session.add(EmailOtp(
        email=email,
        code_hash=otp_digest(email, code),
        expires_at=now_utc() + timedelta(minutes=OTP_TTL_MINUTES),
        attempts=0,
        created_at=now_utc(),
    ))
    db.session.commit()

    base = {"expires_in": OTP_TTL_MINUTES * 60, "resend_in": OTP_RESEND_SECONDS}
    if sent:
        return jsonify(success=True, sent=True, message="Verification code sent to your email.", **base)
    if OTP_FALLBACK_ENABLED:
        # Never block Sign Up: the code is shown on screen when email delivery is unavailable.
        return jsonify(success=True, sent=False, fallback_otp=code, message="Demo OTP generated", **base)
    raise ApiError("We could not send the verification email. Please try again shortly.", 502)


@app.post("/api/signup")
def api_signup():
    d = body()
    name = clean(d.get("institute_name"), 120)
    owner = clean(d.get("owner_name"), 120)
    email = clean_email(d.get("email"))
    mobile = norm_mobile(d.get("mobile"))
    password = str(d.get("password") or "")
    otp = clean(d.get("otp"), 6)
    if not name or not owner:
        raise ApiError("Institute name and owner name are required.")
    if not EMAIL_RE.match(email):
        raise ApiError("Enter a valid email address.")
    if not MOBILE_RE.match(mobile):
        raise ApiError("Enter a valid 10-digit mobile number.")
    if len(password) < 6:
        raise ApiError("Password must be at least 6 characters.")
    if not OTP_RE.match(otp):
        raise ApiError("Enter the 6-digit code.")
    if Coaching.query.filter_by(mobile=mobile).first():
        raise ApiError("This mobile number is already registered. Please log in.", 409)
    if Coaching.query.filter_by(email=email).first():
        raise ApiError("This email is already registered. Please log in.", 409)

    verify_otp(email, otp)

    c = Coaching(
        name=name,
        owner_name=owner,
        email=email,
        mobile=mobile,
        password_hash=generate_password_hash(password),
        accent="gold",
        status="active",
        expiry_date=today() + timedelta(days=TRIAL_DAYS),
        created_at=now_utc(),
    )
    db.session.add(c)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        raise ApiError("This mobile or email is already registered. Please log in.", 409)
    login_session(c)
    return jsonify(ok=True, coaching=coaching_summary(c))


@app.post("/api/login")
def api_login():
    d = body()
    mobile = norm_mobile(d.get("mobile"))
    password = str(d.get("password") or "")
    c = Coaching.query.filter_by(mobile=mobile).first() if MOBILE_RE.match(mobile) else None
    if c is None or not check_password_hash(c.password_hash, password):
        time.sleep(0.6)
        raise ApiError("Invalid mobile number or password.", 401)
    login_session(c)
    reason = lock_reason(c)
    return jsonify(ok=True, coaching=coaching_summary(c), locked=bool(reason), reason=reason)


@app.post("/api/logout")
def api_logout():
    session.clear()
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Owner: dashboard and settings
# ---------------------------------------------------------------------------
@app.get("/api/dashboard")
@owner_required
def api_dashboard():
    day = parse_date(request.args.get("date"), today())
    return jsonify(build_dashboard(g.coaching, day))


def wa_provider(url):
    """'wasenderapi' when the saved URL is a WasenderAPI endpoint, otherwise 'ultramsg' (standard format)."""
    if not url:
        return ""
    return "wasenderapi" if "wasenderapi" in url.lower() else "ultramsg"


@app.put("/api/settings")
@owner_required
def api_settings():
    c = g.coaching
    d = body()
    if "name" in d:
        name = clean(d.get("name"), 120)
        if not name:
            raise ApiError("Institute name cannot be empty.")
        c.name = name
    if "address" in d:
        c.address = clean(d.get("address"), 255)
    if "tagline" in d:
        c.tagline = clean(d.get("tagline"), 160)
    if "phone" in d:
        c.phone = clean(d.get("phone"), 30)
    if d.get("clear_wa"):
        c.wa_url = ""
        c.wa_token = ""
    elif "wa_url" in d or "wa_token" in d:
        url = clean(d.get("wa_url"), 500) or c.wa_url
        token = clean(d.get("wa_token"), 300) or c.wa_token
        if url and not is_allowed_api_url(url):
            allowed = ", ".join(sorted(ALLOWED_WA_HOSTS))
            raise ApiError(f"API URL must be an https endpoint on: {allowed}.")
        c.wa_url = url
        c.wa_token = token
    db.session.commit()
    return jsonify(ok=True, coaching=coaching_summary(c))


# ---------------------------------------------------------------------------
# Owner: batches
# ---------------------------------------------------------------------------
def parse_batch(d):
    name = clean(d.get("name"), 120)
    if not name:
        raise ApiError("Batch name is required.")
    category = clean(d.get("category"), 30)
    if category not in CATEGORIES:
        raise ApiError("Choose a valid category.")
    stream = clean(d.get("stream"), 30)
    if stream not in STREAMS:
        raise ApiError("Choose a valid stream.")
    fee = to_int(d.get("fee"), 0)
    if fee < 0:
        raise ApiError("Fee cannot be negative.")
    return {
        "name": name,
        "category": category,
        "cls": clean(d.get("cls"), 60),
        "stream": stream,
        "timing": clean(d.get("timing"), 60),
        "fee": fee,
    }


@app.post("/api/batches")
@owner_required
def batch_create():
    values = parse_batch(body())
    b = Batch(coaching_id=g.coaching.id, **values)
    db.session.add(b)
    db.session.commit()
    return jsonify(ok=True, id=b.id)


@app.put("/api/batches/<int:bid>")
@owner_required
def batch_update(bid):
    b = owned(Batch, bid)
    for k, v in parse_batch(body()).items():
        setattr(b, k, v)
    db.session.commit()
    return jsonify(ok=True, id=b.id)


@app.delete("/api/batches/<int:bid>")
@owner_required
def batch_remove(bid):
    delete_batch(owned(Batch, bid))
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Owner: students
# ---------------------------------------------------------------------------
def parse_student(d):
    name = clean(d.get("name"), 120)
    if not name:
        raise ApiError("Student name is required.")
    batch = owned(Batch, to_int(d.get("batch_id"), 0)) if d.get("batch_id") else None
    if batch is None:
        raise ApiError("Select a batch for this student.")
    parent_wa = norm_mobile(d.get("parent_wa"))
    if parent_wa and not MOBILE_RE.match(parent_wa):
        raise ApiError("Parent WhatsApp must be a valid 10-digit mobile number.")
    fee = to_int(d.get("fee"), batch.fee)
    if fee < 0:
        raise ApiError("Fee cannot be negative.")
    return {
        "batch_id": batch.id,
        "name": name,
        "roll": clean(d.get("roll"), 30),
        "parent_name": clean(d.get("parent_name"), 120),
        "parent_wa": parent_wa,
        "school": clean(d.get("school"), 160),
        "fee": fee,
        "due_day": min(28, max(1, to_int(d.get("due_day"), 5))),
    }


@app.post("/api/students")
@owner_required
def student_create():
    values = parse_student(body())
    s = Student(coaching_id=g.coaching.id, created_at=now_utc(), **values)
    db.session.add(s)
    db.session.commit()
    return jsonify(ok=True, id=s.id)


@app.put("/api/students/<int:sid>")
@owner_required
def student_update(sid):
    s = owned(Student, sid)
    for k, v in parse_student(body()).items():
        setattr(s, k, v)
    db.session.commit()
    return jsonify(ok=True, id=s.id)


@app.delete("/api/students/<int:sid>")
@owner_required
def student_remove(sid):
    delete_student(owned(Student, sid))
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Owner: fees (collect, edit, revert)
# ---------------------------------------------------------------------------
def parse_payment(d, current=None):
    amount = to_int(d.get("amount"), 0)
    if amount <= 0:
        raise ApiError("Enter a valid amount greater than zero.")
    mode = clean(d.get("mode"), 8)
    if mode not in MODES:
        raise ApiError("Payment mode must be Cash or UPI.")
    fallback = current.pay_date if current else today()
    pay_date = parse_date(d.get("date"), fallback)
    return amount, mode, pay_date, clean(d.get("remark"), 160)


@app.post("/api/fees/collect")
@owner_required
def fee_collect():
    d = body()
    s = owned(Student, to_int(d.get("student_id"), 0))
    amount, mode, pay_date, remark = parse_payment(d)
    p = Payment(
        coaching_id=g.coaching.id,
        student_id=s.id,
        amount=amount,
        mode=mode,
        pay_date=pay_date,
        month=month_of(pay_date),
        remark=remark,
        created_at=now_utc(),
    )
    db.session.add(p)
    db.session.flush()
    p.receipt_no = make_receipt(p)
    db.session.commit()
    return jsonify(ok=True, payment=payment_json(p))


@app.put("/api/fees/<int:pid>")
@owner_required
def fee_update(pid):
    p = owned(Payment, pid)
    d = body()
    amount, mode, pay_date, remark = parse_payment(
        {
            "amount": d.get("amount", p.amount),
            "mode": d.get("mode", p.mode),
            "date": d.get("date", p.pay_date.isoformat()),
            "remark": d.get("remark", p.remark),
        },
        current=p,
    )
    p.amount, p.mode, p.pay_date, p.month, p.remark = amount, mode, pay_date, month_of(pay_date), remark
    db.session.commit()
    return jsonify(ok=True, payment=payment_json(p))


@app.delete("/api/fees/<int:pid>")
@owner_required
def fee_revert(pid):
    db.session.delete(owned(Payment, pid))
    db.session.commit()
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Owner: attendance
# ---------------------------------------------------------------------------
@app.post("/api/attendance")
@owner_required
def attendance_mark():
    d = body()
    day = parse_date(d.get("day"))
    if day is None:
        raise ApiError("Choose a valid date.")
    s = owned(Student, to_int(d.get("student_id"), 0))
    status = clean(d.get("status"), 1).upper()
    if status not in ATT_STATUSES:
        raise ApiError("Status must be P, A or L.")
    row = Attendance.query.filter_by(student_id=s.id, day=day).first()
    if row:
        row.status = status
    else:
        db.session.add(Attendance(coaching_id=g.coaching.id, student_id=s.id, day=day, status=status))
    db.session.commit()
    return jsonify(ok=True)


@app.post("/api/attendance/bulk")
@owner_required
def attendance_bulk():
    d = body()
    day = parse_date(d.get("day"))
    if day is None:
        raise ApiError("Choose a valid date.")
    b = owned(Batch, to_int(d.get("batch_id"), 0))
    existing = {a.student_id for a in Attendance.query.filter_by(coaching_id=g.coaching.id, day=day).all()}
    added = 0
    for s in Student.query.filter_by(coaching_id=g.coaching.id, batch_id=b.id).all():
        if s.id not in existing:
            db.session.add(Attendance(coaching_id=g.coaching.id, student_id=s.id, day=day, status="P"))
            added += 1
    db.session.commit()
    return jsonify(ok=True, added=added)


# ---------------------------------------------------------------------------
# Owner: tests
# ---------------------------------------------------------------------------
@app.post("/api/tests")
@owner_required
def test_create():
    d = body()
    name = clean(d.get("name"), 120)
    max_marks = to_float(d.get("max_marks"))
    if not name:
        raise ApiError("Test name is required.")
    if max_marks is None or max_marks <= 0:
        raise ApiError("Max marks must be greater than zero.")
    batch = owned(Batch, to_int(d.get("batch_id"), 0))
    test_date = parse_date(d.get("test_date"), today())
    scores = d.get("scores") or {}
    if not isinstance(scores, dict):
        raise ApiError("Invalid scores.")
    t = Test(
        coaching_id=g.coaching.id,
        batch_id=batch.id,
        name=name,
        max_marks=max_marks,
        test_date=test_date,
        created_at=now_utc(),
    )
    db.session.add(t)
    db.session.flush()
    for sid_raw, marks_raw in scores.items():
        marks = to_float(marks_raw)
        if marks is None:
            continue
        s = owned(Student, to_int(sid_raw, 0))
        if s.batch_id != batch.id:
            raise ApiError(f"{s.name} is not in this batch.")
        if marks < 0 or marks > max_marks:
            raise ApiError(f"Marks for {s.name} must be between 0 and {max_marks:g}.")
        db.session.add(TestScore(test_id=t.id, student_id=s.id, marks=marks))
    db.session.commit()
    return jsonify(ok=True, test={"id": t.id})


@app.delete("/api/tests/<int:tid>")
@owner_required
def test_remove(tid):
    t = owned(Test, tid)
    TestScore.query.filter_by(test_id=t.id).delete(synchronize_session=False)
    db.session.delete(t)
    db.session.commit()
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Owner: 1-click bulk WhatsApp broadcast (WasenderAPI or UltraMsg / standard API)
# ---------------------------------------------------------------------------
def format_phone(ten_digit):
    """Returns the 12-digit Indian format 91XXXXXXXXXX, or None when the number is not a valid mobile."""
    digits = "91" + ten_digit if len(ten_digit) == 10 else ten_digit
    return digits if PHONE_RE.match(digits) else None


def personalize(template, student, parent):
    return template.replace("{student_name}", student).replace("{parent_name}", parent)


def _json_or_empty(resp):
    try:
        payload = resp.json()
    except ValueError:
        return {}
    return payload if isinstance(payload, dict) else {}


def send_wasender(url, token, phone, text):
    """WasenderAPI: JSON body with a Bearer token. Returns (ok, detail)."""
    try:
        resp = requests.post(
            url,
            json={"to": phone, "text": text},
            headers={"Authorization": f"Bearer {token}"},
            timeout=SEND_TIMEOUT,
        )
    except requests.RequestException as exc:
        return False, f"Network error ({exc.__class__.__name__})"
    payload = _json_or_empty(resp)
    rejected = resp.status_code >= 300 or payload.get("success") is False or bool(payload.get("error"))
    if rejected:
        detail = payload.get("message") or payload.get("error") or f"HTTP {resp.status_code}"
        return False, str(detail)[:200]
    return True, str(payload.get("id") or payload.get("message") or "accepted")[:100]


def send_ultramsg(url, token, phone, text):
    """UltraMsg and other standard APIs: form data with a token. Returns (ok, detail)."""
    try:
        resp = requests.post(
            url,
            data={"token": token, "to": phone, "body": text},
            timeout=SEND_TIMEOUT,
        )
    except requests.RequestException as exc:
        return False, f"Network error ({exc.__class__.__name__})"
    payload = _json_or_empty(resp)
    rejected = (
        resp.status_code != 200
        or bool(payload.get("error"))
        or str(payload.get("sent", "true")).lower() == "false"
    )
    if rejected:
        detail = payload.get("error") or payload.get("message") or f"HTTP {resp.status_code}"
        return False, str(detail)[:200]
    return True, str(payload.get("id") or "accepted")[:100]


@app.post("/api/send-bulk-notice")
@owner_required
def send_bulk_notice():
    c = g.coaching
    d = body()
    message = clean(d.get("message"), MAX_MESSAGE_CHARS)
    if not message:
        raise ApiError("Notice message is empty.")

    raw_batch = d.get("batch_id", "all")
    if raw_batch in (None, "", "all"):
        batch = None
    else:
        batch = owned(Batch, to_int(raw_batch, 0))

    students = Student.query.filter_by(coaching_id=c.id).order_by(Student.id).all()
    targets = [
        s for s in students
        if s.parent_wa and (batch is None or s.batch_id == batch.id)
    ]
    if not targets:
        raise ApiError("No parents with a WhatsApp number in this selection.")
    if len(targets) > MAX_RECIPIENTS:
        raise ApiError(f"Maximum {MAX_RECIPIENTS} recipients per send.")

    url = (c.wa_url or "").strip()
    token = (c.wa_token or "").strip()
    if not url or not token:
        raise ApiError(
            NO_CREDENTIALS_MESSAGE,
            400,
            needs_credentials=True,
            total=len(targets),
            copy_text=message,
        )
    if not is_allowed_api_url(url):
        raise ApiError("Saved WhatsApp API URL is not allowed. Update it in Settings.")

    provider = wa_provider(url)
    send_one = send_wasender if provider == "wasenderapi" else send_ultramsg

    logs, sent, failed = [], 0, 0
    for idx, s in enumerate(targets):
        phone = format_phone(s.parent_wa)
        entry = {
            "time": datetime.now(IST).strftime("%H:%M:%S"),
            "student_name": s.name,
            "parent_name": s.parent_name or "Parent",
            "phone": phone or s.parent_wa,
        }
        if phone is None:
            ok, detail = False, "Invalid Indian mobile number"
        else:
            text = personalize(message, s.name, s.parent_name or "Parent")
            ok, detail = send_one(url, token, phone, text)
            if idx < len(targets) - 1:
                time.sleep(SEND_DELAY)
        if ok:
            sent += 1
            entry.update(status="sent", detail=detail)
        else:
            failed += 1
            entry.update(status="failed", detail=detail)
        logs.append(entry)

    total = len(targets)
    if failed == 0:
        summary = f"✅ Sent to {sent}/{total} Parents via WhatsApp"
    else:
        summary = f"⚠️ Sent to {sent}/{total} Parents via WhatsApp · {failed} failed"

    return jsonify(
        success=sent > 0,
        provider=provider,
        summary=summary,
        total=total,
        sent_count=sent,
        failed_count=failed,
        logs=logs,
    )


# ---------------------------------------------------------------------------
# Operator console API (reachable from /super-admin)
# ---------------------------------------------------------------------------
@app.post("/api/admin/login")
def admin_login():
    d = body()
    password = str(d.get("password") or "")
    if hmac.compare_digest(password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")):
        session["admin"] = True
        return jsonify(ok=True)
    time.sleep(1.0)
    raise ApiError("Incorrect operator password.", 401)


@app.post("/api/admin/logout")
def admin_logout():
    session.pop("admin", None)
    return jsonify(ok=True)


@app.get("/api/admin/coachings")
@admin_required
def admin_list():
    t = today()
    counts = dict(db.session.query(Student.coaching_id, db.func.count(Student.id)).group_by(Student.coaching_id).all())
    rows = []
    for c in Coaching.query.order_by(Coaching.id.desc()).all():
        if c.status == "suspended":
            label = "Suspended"
        elif c.expiry_date < t:
            label = "Expired"
        else:
            label = "Active"
        rows.append({
            "id": c.id,
            "name": c.name,
            "owner_name": c.owner_name,
            "email": c.email or "",
            "mobile": c.mobile,
            "students": counts.get(c.id, 0),
            "expiry_date": c.expiry_date.isoformat(),
            "status": label,
        })
    return jsonify(coaching=rows)


@app.post("/api/admin/coaching/<int:cid>/action")
@admin_required
def admin_action(cid):
    action = clean(body().get("action"), 20)
    if action not in ADMIN_ACTIONS:
        raise ApiError("Unknown action.")
    c = db.session.get(Coaching, cid)
    if c is None:
        raise ApiError("Institute not found.", 404)
    if action == "renew":
        c.expiry_date = max(c.expiry_date, today()) + timedelta(days=TRIAL_DAYS)
        db.session.commit()
        return jsonify(ok=True, expiry_date=c.expiry_date.isoformat())
    if action == "suspend":
        c.status = "suspended"
        db.session.commit()
        return jsonify(ok=True)
    if action == "activate":
        c.status = "active"
        db.session.commit()
        return jsonify(ok=True)
    purge_coaching(c)
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Startup: create tables, then add the email column to existing databases
# ---------------------------------------------------------------------------
def migrate_schema():
    """Adds coachings.email to databases created before this version. Safe to run repeatedly."""
    insp = inspect(db.engine)
    if "coachings" not in insp.get_table_names():
        return
    columns = {col["name"] for col in insp.get_columns("coachings")}
    with db.engine.begin() as conn:
        if "email" not in columns:
            conn.execute(text("ALTER TABLE coachings ADD COLUMN email VARCHAR(160)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_coachings_email ON coachings (email)"))


def init_db():
    try:
        with app.app_context():
            db.create_all()
            migrate_schema()
    except Exception as exc:  # several gunicorn workers may race on first boot
        app.logger.warning("Database init skipped: %s", exc)


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
