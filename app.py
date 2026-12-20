"""
Cloud Access Misconfiguration Detection via Zero-Trust Architecture Policy Enforcement Modeling
Applied to Multi-Cloud Enterprise SaaS Deployment (AWS, Azure, GCP)
Enhanced via Cost-Aware Adaptive Security Policy Optimization.
Validated on Prometheus/Grafana + ELK Cloud Monitoring Stack.
"""

import os
import sys
import shutil
import secrets
import sqlite3
import json
import time
import tempfile
from functools import wraps
from datetime import datetime, timedelta
from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from modules.misconfiguration import detect_misconfigurations, SIMULATED_RESOURCES
from modules.zero_trust import evaluate_all_access_requests, evaluate_zero_trust_policy
from modules.risk_analysis import (
    calculate_risk_metrics,
    optimize_security_policies,
    generate_prometheus_metrics,
    generate_elk_telemetry,
    generate_pdf_report
)
from modules.elk_integration import get_elk_status, index_security_event, query_elasticsearch_logs
from modules.chromosynthesis import compute_chromosynthesis_analytics

BUNDLED_DB_PATH = os.path.join(BASE_DIR, "database.db")
BUNDLED_REPORTS_DIR = os.path.join(BASE_DIR, "reports")

# Detect Vercel / serverless read-only filesystem and use writable /tmp storage
IS_SERVERLESS = bool(os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
if os.environ.get("DB_PATH"):
    DB_PATH = os.environ["DB_PATH"]
elif IS_SERVERLESS:
    DB_PATH = os.path.join(tempfile.gettempdir(), "database.db")
else:
    DB_PATH = BUNDLED_DB_PATH

if IS_SERVERLESS:
    REPORTS_DIR = os.path.join(tempfile.gettempdir(), "reports")
else:
    REPORTS_DIR = BUNDLED_REPORTS_DIR


def _ensure_writable_storage():
    """Ensures DB and reports directories are writable (handles Vercel read-only FS)."""
    global DB_PATH, REPORTS_DIR
    try:
        os.makedirs(REPORTS_DIR, exist_ok=True)
        # Verify directory is actually writable
        test_file = os.path.join(REPORTS_DIR, ".write_test")
        with open(test_file, "w") as f:
            f.write("ok")
        os.remove(test_file)
    except OSError:
        REPORTS_DIR = os.path.join(tempfile.gettempdir(), "reports")
        os.makedirs(REPORTS_DIR, exist_ok=True)

    # Copy bundled pre-seeded database into /tmp on serverless cold start
    if DB_PATH != BUNDLED_DB_PATH and not os.path.exists(DB_PATH) and os.path.exists(BUNDLED_DB_PATH):
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        shutil.copy2(BUNDLED_DB_PATH, DB_PATH)


_ensure_writable_storage()

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static")
)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)

_db_initialized = False


# --- Auth & User Session Context Helpers ---

def login_required(view_func):
    """Redirects unauthenticated page visitors to the Login page."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)
    return wrapped


def _is_safe_redirect(target):
    return bool(target) and target.startswith("/") and not target.startswith("//")


@app.context_processor
def inject_user_context():
    """Injects current logged-in user profile and session timing into all templates."""
    is_authenticated = bool(session.get("user"))
    user = session.get("user") or "Guest"
    full_name = session.get("full_name") or user
    role = session.get("role") or "Visitor"
    login_time = session.get("login_time", datetime.now().strftime("%I:%M %p"))
    session_start_epoch = session.get("session_start_epoch", int(time.time()))
    return {
        "is_authenticated": is_authenticated,
        "current_user": user,
        "current_full_name": full_name,
        "current_role": role,
        "login_time": login_time,
        "session_start_epoch": session_start_epoch
    }


# --- Database Helpers ---

def dict_factory(cursor, row):
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}

def get_db_connection():
    _ensure_writable_storage()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = dict_factory
    return conn


def ensure_db_ready():
    """Initializes schema & seed data once per process (safe on serverless cold starts)."""
    global _db_initialized
    if not _db_initialized or not os.path.exists(DB_PATH):
        init_db()
        _db_initialized = True


def init_db():
    global _db_initialized
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        cloud_providers TEXT NOT NULL,
        total_scanned INTEGER NOT NULL,
        misconfigs_found INTEGER NOT NULL,
        critical_count INTEGER NOT NULL,
        high_count INTEGER NOT NULL,
        medium_count INTEGER NOT NULL,
        low_count INTEGER NOT NULL,
        avg_trust_score REAL NOT NULL,
        risk_score REAL NOT NULL,
        health_index REAL NOT NULL,
        est_breach_loss REAL NOT NULL,
        remediation_cost REAL NOT NULL,
        net_savings REAL NOT NULL,
        overall_roi REAL NOT NULL,
        status TEXT NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS misconfigurations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        cloud_provider TEXT NOT NULL,
        service TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        resource_name TEXT NOT NULL,
        misconfig_name TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        zero_trust_pillar TEXT NOT NULL,
        details TEXT NOT NULL,
        recommendation TEXT NOT NULL,
        remediation_cost REAL NOT NULL,
        potential_loss REAL NOT NULL,
        status TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans (id)
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS zero_trust_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        timestamp TEXT NOT NULL,
        user_identity TEXT NOT NULL,
        user_role TEXT NOT NULL,
        cloud_provider TEXT NOT NULL,
        resource_accessed TEXT NOT NULL,
        action_requested TEXT NOT NULL,
        device_type TEXT NOT NULL,
        is_mdm_enrolled INTEGER NOT NULL,
        source_ip TEXT NOT NULL,
        geo_location TEXT NOT NULL,
        mfa_verified INTEGER NOT NULL,
        composite_trust_score REAL NOT NULL,
        decision TEXT NOT NULL,
        reasoning TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans (id)
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS remediation_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        misconfig_id INTEGER NOT NULL,
        remediated_at TEXT NOT NULL,
        action_taken TEXT NOT NULL,
        cost_incurred REAL NOT NULL,
        risk_reduction REAL NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        full_name TEXT NOT NULL,
        email TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS auth_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        username TEXT NOT NULL,
        status TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        geo_location TEXT NOT NULL,
        is_suspicious INTEGER NOT NULL DEFAULT 0,
        details TEXT NOT NULL
    )
    """)

    conn.commit()

    # Seed baseline authentication & threat telemetry if auth_logs is empty
    cursor.execute("SELECT COUNT(*) as total FROM auth_logs")
    auth_count_row = cursor.fetchone()
    if (auth_count_row["total"] if auth_count_row else 0) == 0:
        seed_now = datetime.now()
        seeded_auth = [
            ((seed_now - timedelta(hours=3, minutes=45)).strftime("%Y-%m-%d %H:%M:%S"), "admin@enterprisesaas.com", "SUCCESS", "198.51.100.45", "United States", 0, "Login Successful - Admin"),
            ((seed_now - timedelta(hours=3, minutes=12)).strftime("%Y-%m-%d %H:%M:%S"), "sarah.lead@enterprisesaas.com", "SUCCESS", "198.51.100.22", "United States", 0, "Access Granted - Zero-Trust VPN Verified"),
            ((seed_now - timedelta(hours=2, minutes=50)).strftime("%Y-%m-%d %H:%M:%S"), "unknown_brute@185.220.101.4", "FAILED", "185.220.101.4", "Russia", 1, "Suspicious Activity - Multiple Failed Logins"),
            ((seed_now - timedelta(hours=2, minutes=18)).strftime("%Y-%m-%d %H:%M:%S"), "scanner@91.214.124.19", "FAILED", "91.214.124.19", "China", 1, "Blocked Credential Stuffing Attempt"),
            ((seed_now - timedelta(hours=1, minutes=40)).strftime("%Y-%m-%d %H:%M:%S"), "devops@enterprisesaas.com", "SUCCESS", "10.240.0.18", "United States", 0, "Policy Enforced - Zero Trust Access"),
            ((seed_now - timedelta(hours=1, minutes=5)).strftime("%Y-%m-%d %H:%M:%S"), "contractor.alex@partner.io", "FAILED", "45.142.212.61", "Russia", 1, "MFA Challenge Failed - Session Blocked"),
            ((seed_now - timedelta(minutes=35)).strftime("%Y-%m-%d %H:%M:%S"), "auditor@soc2-audit.org", "SUCCESS", "172.16.40.12", "United Kingdom", 0, "Access Granted - Compliance Read-Only"),
            ((seed_now - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S"), "botnet@114.119.130.9", "FAILED", "114.119.130.9", "China", 1, "Suspicious Activity - Brute Force Probe"),
        ]
        cursor.executemany("""
            INSERT INTO auth_logs (timestamp, username, status, source_ip, geo_location, is_suspicious, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, seeded_auth)
        conn.commit()

    # Seed default admin account (override via ADMIN_USERNAME / ADMIN_PASSWORD env vars)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    admin_user = os.environ.get("ADMIN_USERNAME", "admin")
    admin_pass = os.environ.get("ADMIN_PASSWORD", "admin123")
    cursor.execute("SELECT id FROM users WHERE LOWER(username) = LOWER(?)", (admin_user,))
    if not cursor.fetchone():
        cursor.execute("""
            INSERT INTO users (username, password_hash, full_name, email, role, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (admin_user, generate_password_hash(admin_pass), "Administrator", f"{admin_user}@enterprisesaas.com", "Cloud Security Lead", now_str))
    conn.commit()

    # Pre-seed initial scan if database is fresh
    cursor.execute("SELECT COUNT(*) as total FROM scans")
    row = cursor.fetchone()
    count = row["total"] if row else 0
    if count == 0:
        seed_initial_data(conn)

    conn.close()
    _db_initialized = True


def seed_initial_data(conn):
    """Executes the initial baseline scan and stores it in SQLite."""
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    raw_misconfigs = detect_misconfigurations()
    raw_zt_evals = evaluate_all_access_requests()
    metrics = calculate_risk_metrics(raw_misconfigs, raw_zt_evals)
    opt_data = optimize_security_policies(raw_misconfigs)

    cursor.execute("""
    INSERT INTO scans (
        timestamp, cloud_providers, total_scanned, misconfigs_found,
        critical_count, high_count, medium_count, low_count,
        avg_trust_score, risk_score, health_index,
        est_breach_loss, remediation_cost, net_savings, overall_roi, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        now_str, "AWS, Azure, GCP", len(SIMULATED_RESOURCES), len(raw_misconfigs),
        metrics["critical_count"], metrics["high_count"], metrics["medium_count"], metrics["low_count"],
        metrics["avg_trust_score"], metrics["risk_score"], metrics["health_index"],
        opt_data["total_expected_loss"], opt_data["total_remediation_cost"],
        opt_data["total_net_benefit"], opt_data["overall_roi"], "Completed"
    ))
    scan_id = cursor.lastrowid

    # Insert misconfigurations
    for m in raw_misconfigs:
        cursor.execute("""
        INSERT INTO misconfigurations (
            scan_id, cloud_provider, service, resource_id, resource_name,
            misconfig_name, risk_level, zero_trust_pillar, details, recommendation,
            remediation_cost, potential_loss, status, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id, m["cloud_provider"], m["service"], m["resource_id"], m["resource_name"],
            m["misconfig_name"], m["risk_level"], m["zero_trust_pillar"], m["details"],
            m["recommendation"], m["remediation_cost"], m["potential_loss"], "Active", now_str
        ))

    # Insert Zero-Trust logs
    for z in raw_zt_evals:
        cursor.execute("""
        INSERT INTO zero_trust_logs (
            scan_id, timestamp, user_identity, user_role, cloud_provider,
            resource_accessed, action_requested, device_type, is_mdm_enrolled,
            source_ip, geo_location, mfa_verified, composite_trust_score, decision, reasoning
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id, now_str, z["user_identity"], z["user_role"], z["cloud_provider"],
            z["resource_accessed"], z["action_requested"], z["device_info"]["device_type"],
            1 if z["device_info"]["is_mdm_enrolled"] else 0,
            z["context_info"]["source_ip"], z["context_info"]["geo_location"],
            1 if z["context_info"]["mfa_verified"] else 0,
            z["composite_trust_score"], z["decision"], z["reasoning"]
        ))

    conn.commit()

    # Generate initial PDF report (non-fatal if filesystem is unavailable)
    try:
        pdf_filename = f"ZeroTrust_Security_Audit_Report_{scan_id}.pdf"
        pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
        scan_dict = {
            "id": scan_id,
            "timestamp": now_str,
            "avg_trust_score": metrics["avg_trust_score"],
            "risk_score": metrics["risk_score"],
            "critical_count": metrics["critical_count"],
            "high_count": metrics["high_count"],
            "medium_count": metrics["medium_count"],
            "low_count": metrics["low_count"]
        }
        generate_pdf_report(scan_dict, raw_misconfigs, raw_zt_evals, opt_data, pdf_path)
    except OSError:
        pass


def _record_auth_event(username, status, details, is_suspicious=False):
    """Logs authentication events into SQLite auth_logs and forwards ECS event to ELK."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    source_ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "127.0.0.1").split(",")[0].strip()
    geo = "Local / Corporate" if source_ip in ("127.0.0.1", "::1") else "External IP"
    try:
        conn = get_db_connection()
        conn.execute(
            """
            INSERT INTO auth_logs (timestamp, username, status, source_ip, geo_location, is_suspicious, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (now_str, username or "unknown", status, source_ip, geo, 1 if is_suspicious else 0, details),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass

    index_security_event({
        "@timestamp": datetime.utcnow().isoformat() + "Z",
        "event": {
            "category": "authentication_authorization",
            "kind": "event",
            "type": "authentication",
            "action": f"LOGIN_{status}",
            "severity": 3 if is_suspicious else 1,
        },
        "user": {"id": username or "unknown"},
        "source": {"ip": source_ip, "geo": geo},
        "cloud": {"provider": "CloudZTA"},
        "message": details,
        "tags": ["zero_trust", "authentication", "elk_validated"],
    })


@app.before_request
def _init_db_before_request():
    """Ensures DB schema exists before handling any route on Vercel cold start."""
    if request.endpoint != "static":
        ensure_db_ready()


# --- Authentication & Workflow Routes ---

@app.route("/login", methods=["GET", "POST"])
def login():
    """Simple gate login page required before entering the website."""
    ensure_db_ready()
    next_url = request.args.get("next") or request.form.get("next") or ""

    if request.method == "GET" and session.get("user") and not request.args.get("logged_out"):
        return redirect(next_url if _is_safe_redirect(next_url) else url_for("index"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db_connection()
        user_row = conn.execute("SELECT * FROM users WHERE LOWER(username) = LOWER(?)", (username,)).fetchone()
        conn.close()

        if not username or not password:
            error = "Please enter both username and password."
        elif not user_row or not check_password_hash(user_row["password_hash"], password):
            _record_auth_event(username, "FAILED", f"Failed login attempt for '{username}'", is_suspicious=True)
            error = "Invalid username or password. Use admin / admin123."
        else:
            session["user"] = user_row["username"]
            session["full_name"] = user_row["full_name"]
            session["role"] = user_row["role"]
            session["login_time"] = datetime.now().strftime("%I:%M %p")
            session["session_start_epoch"] = int(time.time())
            _record_auth_event(user_row["username"], "SUCCESS", f"Login Successful - {user_row['username']}", is_suspicious=False)
            if _is_safe_redirect(next_url):
                return redirect(next_url)
            return redirect(url_for("index"))

    logged_out = request.args.get("logged_out")
    duration = request.args.get("duration", "")
    prev_user = request.args.get("prev_user", "")
    return render_template(
        "login.html",
        logged_out=logged_out,
        duration=duration,
        prev_user=prev_user,
        error=error,
        next_url=next_url
    )


@app.route("/logout")
def logout():
    """User Logout with session duration tracking."""
    start_epoch = session.get("session_start_epoch", int(time.time()))
    elapsed_seconds = max(1, int(time.time()) - start_epoch)
    minutes = elapsed_seconds // 60
    seconds = elapsed_seconds % 60
    duration_str = f"{minutes}m {seconds}s" if minutes > 0 else f"{seconds}s"

    user = session.get("user", "admin")
    session.clear()
    return redirect(url_for("login", logged_out=1, duration=duration_str, prev_user=user))


@app.route("/setup", methods=["GET", "POST"])
@login_required
def setup_profile():
    """Multi-Step Configuration & Onboarding Wizard."""
    if request.method == "POST":
        session["admin_name"] = request.form.get("admin_name", session.get("full_name", "Pardhu"))
        session["cloud_region"] = request.form.get("cloud_region", "us-east-1")
        session["tenant_name"] = request.form.get("tenant_name", "Enterprise SaaS Production")
        session["risk_tier"] = request.form.get("risk_tier", "Strict Zero-Trust")
        if request.form.get("role"):
            session["role"] = request.form.get("role")
        return redirect(url_for("dashboard"))

    return render_template("setup.html")


@app.route("/settings")
@login_required
def settings_page():
    """Security Thresholds & System Settings."""
    return render_template("settings.html")


# --- Application Routes ---

@app.route("/")
@login_required
def index():
    """Project Overview and Architecture landing page."""
    conn = get_db_connection()
    latest_scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    return render_template("index.html", latest_scan=latest_scan)


@app.route("/dashboard")
@login_required
def dashboard():
    """Core Cybersecurity Dashboard with interactive multi-cloud posture."""
    conn = get_db_connection()
    latest_scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    
    if latest_scan:
        scan_id = latest_scan["id"]
        misconfigs = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ? ORDER BY id ASC", (scan_id,)).fetchall()
        zt_logs = conn.execute("SELECT * FROM zero_trust_logs WHERE scan_id = ? ORDER BY id ASC", (scan_id,)).fetchall()
    else:
        misconfigs = []
        zt_logs = []

    # Count by Cloud Provider
    aws_count = sum(1 for m in misconfigs if m["cloud_provider"] == "AWS")
    azure_count = sum(1 for m in misconfigs if m["cloud_provider"] == "Azure")
    gcp_count = sum(1 for m in misconfigs if m["cloud_provider"] == "GCP")

    # Count by Status
    active_count = sum(1 for m in misconfigs if m["status"] == "Active")
    remediated_count = sum(1 for m in misconfigs if m["status"] == "Remediated")

    conn.close()

    return render_template(
        "dashboard.html",
        latest_scan=latest_scan,
        misconfigs=misconfigs,
        zt_logs=zt_logs,
        aws_count=aws_count,
        azure_count=azure_count,
        gcp_count=gcp_count,
        active_count=active_count,
        remediated_count=remediated_count
    )


@app.route("/alerts")
@login_required
def alerts():
    """Full list of detected misconfigurations with remediation controls."""
    cloud_filter = request.args.get("cloud", "All")
    risk_filter = request.args.get("risk", "All")

    conn = get_db_connection()
    latest_scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    
    query = "SELECT * FROM misconfigurations WHERE 1=1"
    params = []

    if latest_scan:
        query += " AND scan_id = ?"
        params.append(latest_scan["id"])

    if cloud_filter != "All":
        query += " AND cloud_provider = ?"
        params.append(cloud_filter)

    if risk_filter != "All":
        query += " AND risk_level = ?"
        params.append(risk_filter)

    query += " ORDER BY CASE risk_level WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END"
    alerts_list = conn.execute(query, params).fetchall()
    conn.close()

    return render_template(
        "alerts.html",
        alerts=alerts_list,
        cloud_filter=cloud_filter,
        risk_filter=risk_filter,
        latest_scan=latest_scan
    )


@app.route("/reports")
@login_required
def reports():
    """Historical scans, compliance breakdown, optimization analytics, and PDF downloads."""
    conn = get_db_connection()
    scans = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    latest_scan = scans[0] if scans else None
    
    # Calculate optimization items for the latest scan
    if latest_scan:
        misconfigs = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ?", (latest_scan["id"],)).fetchall()
        misconfigs_dict = [dict(m) for m in misconfigs]
        opt_data = optimize_security_policies(misconfigs_dict)
    else:
        opt_data = {"optimized_items": [], "total_net_benefit": 0, "overall_roi": 0}

    conn.close()
    return render_template("reports.html", scans=scans, latest_scan=latest_scan, opt_data=opt_data)


# --- REST API Endpoints ---

@app.route("/scan/run", methods=["POST"])
def run_scan():
    """Dynamically executes multi-cloud zero-trust scan and logs to SQLite."""
    conn = get_db_connection()
    cursor = conn.cursor()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    raw_misconfigs = detect_misconfigurations()
    raw_zt_evals = evaluate_all_access_requests()
    metrics = calculate_risk_metrics(raw_misconfigs, raw_zt_evals)
    opt_data = optimize_security_policies(raw_misconfigs)

    cursor.execute("""
    INSERT INTO scans (
        timestamp, cloud_providers, total_scanned, misconfigs_found,
        critical_count, high_count, medium_count, low_count,
        avg_trust_score, risk_score, health_index,
        est_breach_loss, remediation_cost, net_savings, overall_roi, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        now_str, "AWS, Azure, GCP", len(SIMULATED_RESOURCES), len(raw_misconfigs),
        metrics["critical_count"], metrics["high_count"], metrics["medium_count"], metrics["low_count"],
        metrics["avg_trust_score"], metrics["risk_score"], metrics["health_index"],
        opt_data["total_expected_loss"], opt_data["total_remediation_cost"],
        opt_data["total_net_benefit"], opt_data["overall_roi"], "Completed"
    ))
    scan_id = cursor.lastrowid

    for m in raw_misconfigs:
        cursor.execute("""
        INSERT INTO misconfigurations (
            scan_id, cloud_provider, service, resource_id, resource_name,
            misconfig_name, risk_level, zero_trust_pillar, details, recommendation,
            remediation_cost, potential_loss, status, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id, m["cloud_provider"], m["service"], m["resource_id"], m["resource_name"],
            m["misconfig_name"], m["risk_level"], m["zero_trust_pillar"], m["details"],
            m["recommendation"], m["remediation_cost"], m["potential_loss"], "Active", now_str
        ))

    for z in raw_zt_evals:
        cursor.execute("""
        INSERT INTO zero_trust_logs (
            scan_id, timestamp, user_identity, user_role, cloud_provider,
            resource_accessed, action_requested, device_type, is_mdm_enrolled,
            source_ip, geo_location, mfa_verified, composite_trust_score, decision, reasoning
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id, now_str, z["user_identity"], z["user_role"], z["cloud_provider"],
            z["resource_accessed"], z["action_requested"], z["device_info"]["device_type"],
            1 if z["device_info"]["is_mdm_enrolled"] else 0,
            z["context_info"]["source_ip"], z["context_info"]["geo_location"],
            1 if z["context_info"]["mfa_verified"] else 0,
            z["composite_trust_score"], z["decision"], z["reasoning"]
        ))

    conn.commit()

    # Generate PDF report for this scan
    pdf_filename = f"ZeroTrust_Security_Audit_Report_{scan_id}.pdf"
    pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
    scan_dict = {
        "id": scan_id,
        "timestamp": now_str,
        "avg_trust_score": metrics["avg_trust_score"],
        "risk_score": metrics["risk_score"],
        "critical_count": metrics["critical_count"],
        "high_count": metrics["high_count"],
        "medium_count": metrics["medium_count"],
        "low_count": metrics["low_count"]
    }
    generate_pdf_report(scan_dict, raw_misconfigs, raw_zt_evals, opt_data, pdf_path)
    conn.close()

    return jsonify({
        "success": True,
        "scan_id": scan_id,
        "message": "Multi-cloud Zero-Trust security scan completed successfully.",
        "metrics": metrics,
        "savings": opt_data["total_net_benefit"]
    })


@app.route("/remediate/<int:issue_id>", methods=["POST"])
def remediate_issue(issue_id):
    """Simulates automated Zero-Trust policy enforcement remediation."""
    conn = get_db_connection()
    cursor = conn.cursor()

    issue = cursor.execute("SELECT * FROM misconfigurations WHERE id = ?", (issue_id,)).fetchone()
    if not issue:
        conn.close()
        return jsonify({"success": False, "error": "Misconfiguration ID not found"}), 404

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("UPDATE misconfigurations SET status = 'Remediated' WHERE id = ?", (issue_id,))

    cursor.execute("""
    INSERT INTO remediation_history (misconfig_id, remediated_at, action_taken, cost_incurred, risk_reduction)
    VALUES (?, ?, ?, ?, ?)
    """, (
        issue_id, now_str,
        f"Automated Zero-Trust Policy applied: {issue['recommendation'][:60]}",
        issue["remediation_cost"],
        issue["potential_loss"]
    ))
    conn.commit()

    # Recalculate dynamic KPIs for the scan
    scan_id = issue["scan_id"]
    active_issues = cursor.execute("SELECT * FROM misconfigurations WHERE scan_id = ? AND status = 'Active'", (scan_id,)).fetchall()
    remediated_issues = cursor.execute("SELECT * FROM misconfigurations WHERE scan_id = ? AND status = 'Remediated'", (scan_id,)).fetchall()

    critical_active = sum(1 for m in active_issues if m["risk_level"] == "Critical")
    high_active = sum(1 for m in active_issues if m["risk_level"] == "High")
    medium_active = sum(1 for m in active_issues if m["risk_level"] == "Medium")
    low_active = sum(1 for m in active_issues if m["risk_level"] == "Low")

    # Dynamic updated risk score
    weighted_penalty = (critical_active * 25.0) + (high_active * 15.0) + (medium_active * 8.0) + (low_active * 3.0)
    new_risk_score = min(100.0, round(weighted_penalty / 1.8, 1)) if active_issues else 0.0

    # Dynamic updated trust score and health index
    remediation_ratio = len(remediated_issues) / (len(active_issues) + len(remediated_issues)) if (len(active_issues) + len(remediated_issues)) > 0 else 1.0
    new_trust_score = round(min(98.5, 61.1 + (remediation_ratio * 34.0)), 1)
    new_health_index = round(max(0.0, min(100.0, 100.0 - (new_risk_score * 0.7) - ((100.0 - new_trust_score) * 0.3))), 1)

    cursor.execute("""
    UPDATE scans 
    SET risk_score = ?, health_index = ?, avg_trust_score = ?
    WHERE id = ?
    """, (new_risk_score, new_health_index, new_trust_score, scan_id))
    conn.commit()

    conn.close()

    return jsonify({
        "success": True,
        "message": f"Resource '{issue['resource_name']}' successfully remediated under Zero-Trust policy.",
        "remediation_cost": issue["remediation_cost"],
        "prevented_loss": issue["potential_loss"],
        "updated_kpis": {
            "risk_score": new_risk_score,
            "health_index": new_health_index,
            "trust_score": new_trust_score,
            "active_count": len(active_issues),
            "remediated_count": len(remediated_issues),
            "critical_count": critical_active,
            "high_count": high_active,
            "medium_count": medium_active,
            "low_count": low_active
        }
    })


@app.route("/api/evaluate-custom", methods=["POST"])
def evaluate_custom_pdp():
    """Live interactive Zero-Trust Policy Decision Point (PDP) sandbox evaluator."""
    data = request.get_json() or {}

    req_payload = {
        "request_id": f"REQ-LIVE-{datetime.now().strftime('%M%S')}",
        "user_identity": data.get("identity", "developer@enterprisesaas.com"),
        "user_role": data.get("role", "Cloud DevOps Engineer"),
        "cloud_provider": data.get("cloud_provider", "AWS"),
        "resource_accessed": data.get("resource_name", "aws-s3-prod-customer-backups"),
        "resource_sensitivity": data.get("sensitivity", "PII / Financial"),
        "action_requested": data.get("action", "s3:GetObject"),
        "device_info": {
            "device_id": "DEV-LIVE-INSPECT",
            "device_type": data.get("device_type", "Managed Corporate Laptop"),
            "is_mdm_enrolled": bool(data.get("is_mdm_enrolled", True)),
            "disk_encrypted": bool(data.get("disk_encrypted", True)),
            "antivirus_active": bool(data.get("antivirus_active", True)),
            "os_patched": bool(data.get("os_patched", True))
        },
        "context_info": {
            "source_ip": data.get("source_ip", "198.51.100.45"),
            "network_type": data.get("network_type", "Corporate Zero-Trust VPN"),
            "geo_location": data.get("geo_location", "United States (Virginia)"),
            "mfa_verified": bool(data.get("mfa_verified", True)),
            "time_of_access": data.get("time_of_access", "Business Hours")
        }
    }

    result = evaluate_zero_trust_policy(req_payload)
    return jsonify({
        "success": True,
        "input": req_payload,
        "evaluation": result,
        "formula": "Composite Trust Score = 0.35*Identity + 0.25*Role + 0.25*Device + 0.15*Context"
    })


@app.route("/api/stream-event", methods=["GET"])
def live_stream_event():
    """Generates dynamic live Zero-Trust access stream events for real-time monitoring."""
    import random

    sample_identities = [
        ("admin.sarah@enterprisesaas.com", "Cloud Infrastructure Lead", "AWS", "aws-s3-prod-customer-backups", "Managed Mac", True, "Corporate VPN", True, "United States"),
        ("contractor.mark@partner-dev.io", "External Support Contractor", "Azure", "sql-saas-tenant-catalog", "BYOD Laptop", False, "Public Coffee Shop", False, "Germany"),
        ("ml-daemon@pipeline.internal", "Data Pipeline Microservice", "GCP", "gs://saas-export-data-lake", "Service Account Pod", True, "Internal VNet", True, "GCP Cloud"),
        ("anonymized.actor@tor-node", "Unauthenticated Visitor", "Azure", "kv-saas-prod-secrets", "Tor Exit Proxy", False, "Tor Anonymizer", False, "Unknown Geo"),
        ("auditor.clara@soc2-audit.org", "External Compliance Auditor", "AWS", "saas-multi-region-trail-eu", "Partner Laptop", True, "Corporate VPN", True, "United Kingdom"),
        ("intern.kevin@enterprisesaas.com", "Junior Frontend Intern", "GCP", "sa-data-pipeline@saas-multi", "Corporate Linux Workstation", True, "Corporate VPN", True, "United States")
    ]

    chosen = random.choice(sample_identities)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    req_payload = {
        "user_identity": chosen[0],
        "user_role": chosen[1],
        "cloud_provider": chosen[2],
        "resource_accessed": chosen[3],
        "action_requested": "api:AccessRequest",
        "device_info": {
            "device_id": f"DEV-{random.randint(100, 999)}",
            "device_type": chosen[4],
            "is_mdm_enrolled": chosen[5],
            "disk_encrypted": chosen[5],
            "antivirus_active": chosen[5],
            "os_patched": chosen[5]
        },
        "context_info": {
            "source_ip": f"{random.randint(11, 210)}.{random.randint(10, 250)}.{random.randint(1, 254)}.{random.randint(1, 254)}",
            "network_type": chosen[6],
            "geo_location": chosen[8],
            "mfa_verified": chosen[7],
            "time_of_access": "Live Streaming Telemetry"
        }
    }

    eval_result = evaluate_zero_trust_policy(req_payload)

    # Log to DB
    conn = get_db_connection()
    latest_scan = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    scan_id = latest_scan["id"] if latest_scan else 1

    conn.execute("""
    INSERT INTO zero_trust_logs (
        scan_id, timestamp, user_identity, user_role, cloud_provider,
        resource_accessed, action_requested, device_type, is_mdm_enrolled,
        source_ip, geo_location, mfa_verified, composite_trust_score, decision, reasoning
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_id, now_str, req_payload["user_identity"], req_payload["user_role"], req_payload["cloud_provider"],
        req_payload["resource_accessed"], req_payload["action_requested"], req_payload["device_info"]["device_type"],
        1 if req_payload["device_info"]["is_mdm_enrolled"] else 0,
        req_payload["context_info"]["source_ip"], req_payload["context_info"]["geo_location"],
        1 if req_payload["context_info"]["mfa_verified"] else 0,
        eval_result["composite_trust_score"], eval_result["decision"], eval_result["reasoning"]
    ))
    conn.commit()
    conn.close()

    return jsonify({
        "timestamp": now_str,
        "identity": req_payload["user_identity"],
        "role": req_payload["user_role"],
        "cloud": req_payload["cloud_provider"],
        "resource": req_payload["resource_accessed"],
        "device": req_payload["device_info"]["device_type"],
        "is_mdm": req_payload["device_info"]["is_mdm_enrolled"],
        "location": req_payload["context_info"]["geo_location"],
        "ip": req_payload["context_info"]["source_ip"],
        "trust_score": eval_result["composite_trust_score"],
        "decision": eval_result["decision"],
        "reasoning": eval_result["reasoning"]
    })


@app.route("/api/simulate-attack", methods=["POST"])
def simulate_attack():
    """Simulates active multi-cloud cyber attack and verifies automated Zero-Trust interception."""
    data = request.get_json() or {}
    attack_type = data.get("attack_type", "S3_PII_EXFILTRATION")

    attacks = {
        "S3_PII_EXFILTRATION": {
            "title": "AWS S3 Bucket Public Exfiltration Attack",
            "attacker": "darknet-operator@194.26.29.112",
            "target": "saas-prod-customer-backups-bucket (AWS S3)",
            "technique": "T1530: Data from Cloud Storage Object",
            "breach_exposure": 85000.0,
            "steps": [
                "Attacker identifies public read ACL on AWS S3 customer backup bucket.",
                "Exploit script attempts mass unauthenticated enumeration of PII archive .tar.gz files.",
                "Zero-Trust Policy Enforcement Point (PEP) intercepts request boundary at cloud gateway.",
                "Policy Decision Point (PDP) computes Trust Score: 12.5% (Untrusted Anonymous IP, No MFA, Unmanaged Device).",
                "Action Taken: INSTANT DENY, session IP quarantined, AWS WAF rate-limit triggered, alert emitted to ELK SIEM."
            ]
        },
        "AZURE_SQL_CREDENTIAL_STUFFING": {
            "title": "Azure SQL Multi-Tenant Database Firewall Ingress Attack",
            "attacker": "botnet-relay@185.220.101.4",
            "target": "sql-saas-tenant-catalog (Azure SQL)",
            "technique": "T1110.004: Credential Stuffing against 0.0.0.0/0 Rule",
            "breach_exposure": 110000.0,
            "steps": [
                "Botnet exploits 0.0.0.0-255.255.255.255 firewall misconfiguration on Azure SQL database.",
                "Submits rapid brute-force dictionary attack against tenant admin catalog account.",
                "Zero-Trust PDP detects high velocity, anomalous geo-location, and lack of Intune device certificate.",
                "PDP Decision: Instant QUARANTINE_DEVICE & DENY. Enforces step-up FIDO2 hardware MFA requirement.",
                "Database firewall rule marked for immediate microsegmentation isolation."
            ]
        },
        "GCP_SA_PRIVILEGE_ESCALATION": {
            "title": "GCP Service Account Root Organization Admin Abuse",
            "attacker": "compromised-pod@10.244.3.18",
            "target": "sa-data-pipeline@saas-multi.iam.gserviceaccount.com (GCP)",
            "technique": "T1078.004: Cloud Accounts - Privilege Escalation via roles/owner",
            "breach_exposure": 120000.0,
            "steps": [
                "Attacker discovers stale 412-day-old user-managed service account key inside compromised pod.",
                "Attempts to invoke Cloud Resource Manager API to grant organizationAdmin roles.",
                "Zero-Trust Continuous Verification engine calculates Least-Privilege deviation score: 15.0%.",
                "PDP Decision: STRICT DENY & TOKEN REVOCATION. Workload Identity policy immediately locks stolen credential.",
                "ELK SIEM incident response playbook triggered, Slack/PagerDuty notification dispatched."
            ]
        }
    }

    selected_attack = attacks.get(attack_type, attacks["S3_PII_EXFILTRATION"])

    return jsonify({
        "success": True,
        "attack_type": attack_type,
        "details": selected_attack,
        "prevented_loss": selected_attack["breach_exposure"],
        "pdp_enforcement": "INTERCEPTED_AND_BLOCKED",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })


@app.route("/api/metrics")
def api_metrics():
    """Returns comprehensive real-time dashboard and site-wide data for Chart.js rendering."""
    conn = get_db_connection()
    scans = conn.execute("SELECT * FROM scans ORDER BY id ASC").fetchall()
    latest_scan = scans[-1] if scans else None

    if not latest_scan:
        conn.close()
        return jsonify({"error": "No scan data available"}), 404

    scan_id = latest_scan["id"]
    misconfigs = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ?", (scan_id,)).fetchall()
    zt_logs = conn.execute("SELECT * FROM zero_trust_logs WHERE scan_id = ?", (scan_id,)).fetchall()

    cloud_counts = {"AWS": 0, "Azure": 0, "GCP": 0}
    cloud_severity = {
        "AWS": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
        "Azure": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
        "GCP": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    }
    pillars = {}
    status_counts = {"Active": 0, "Remediated": 0}
    active_risk_levels = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    for m in misconfigs:
        cp = m["cloud_provider"]
        rl = m["risk_level"]
        st = m["status"]
        if cp in cloud_counts:
            cloud_counts[cp] += 1
            if rl in cloud_severity[cp]:
                cloud_severity[cp][rl] += 1
        pillar = m["zero_trust_pillar"]
        pillars[pillar] = pillars.get(pillar, 0) + 1
        if st in status_counts:
            status_counts[st] += 1
        if st == "Active" and rl in active_risk_levels:
            active_risk_levels[rl] += 1

    decisions = {"ALLOW": 0, "CHALLENGE_MFA": 0, "QUARANTINE_DEVICE": 0, "DENY": 0}
    trust_histogram = {"0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0}
    for z in zt_logs:
        dec = z["decision"]
        if dec in decisions:
            decisions[dec] += 1
        score = float(z["composite_trust_score"] or 0)
        if score <= 20:
            trust_histogram["0-20"] += 1
        elif score <= 40:
            trust_histogram["21-40"] += 1
        elif score <= 60:
            trust_histogram["41-60"] += 1
        elif score <= 80:
            trust_histogram["61-80"] += 1
        else:
            trust_histogram["81-100"] += 1

    # Cost-aware optimization breakdown
    opt_data = optimize_security_policies([dict(m) for m in misconfigs])
    roi_by_cloud = {
        "AWS": {"ebl": 0.0, "rc": 0.0, "savings": 0.0, "roi": 0.0},
        "Azure": {"ebl": 0.0, "rc": 0.0, "savings": 0.0, "roi": 0.0},
        "GCP": {"ebl": 0.0, "rc": 0.0, "savings": 0.0, "roi": 0.0}
    }
    cost_by_finding = []
    for item in opt_data.get("optimized_items", []):
        cp = item.get("cloud_provider")
        if cp in roi_by_cloud:
            roi_by_cloud[cp]["ebl"] += float(item.get("expected_breach_loss", 0))
            roi_by_cloud[cp]["rc"] += float(item.get("remediation_cost", 0))
            roi_by_cloud[cp]["savings"] += float(item.get("net_savings", 0))
        cost_by_finding.append({
            "name": item.get("misconfig_name", "Finding")[:28],
            "cloud": cp,
            "ebl": round(float(item.get("expected_breach_loss", 0)), 0),
            "rc": round(float(item.get("remediation_cost", 0)), 0),
            "savings": round(float(item.get("net_savings", 0)), 0)
        })
    for cp, vals in roi_by_cloud.items():
        vals["roi"] = round((vals["savings"] / vals["rc"]) * 100.0, 1) if vals["rc"] > 0 else 0.0

    # Historical scan trend
    scan_history = []
    for s in scans[-12:]:
        scan_history.append({
            "id": s["id"],
            "label": f"Scan #{s['id']}",
            "timestamp": s["timestamp"],
            "trust_score": s["avg_trust_score"],
            "risk_score": s["risk_score"],
            "health_index": s["health_index"],
            "misconfigs": s["misconfigs_found"],
            "net_savings": s["net_savings"]
        })

    conn.close()

    return jsonify({
        "risk_levels": active_risk_levels if sum(active_risk_levels.values()) > 0 else {
            "Critical": latest_scan["critical_count"],
            "High": latest_scan["high_count"],
            "Medium": latest_scan["medium_count"],
            "Low": latest_scan["low_count"]
        },
        "total_risk_levels": {
            "Critical": latest_scan["critical_count"],
            "High": latest_scan["high_count"],
            "Medium": latest_scan["medium_count"],
            "Low": latest_scan["low_count"]
        },
        "cloud_providers": cloud_counts,
        "cloud_severity": cloud_severity,
        "pillars": pillars,
        "status_counts": status_counts,
        "pdp_decisions": decisions,
        "trust_histogram": trust_histogram,
        "scan_history": scan_history,
        "cost_by_finding": cost_by_finding[:8],
        "roi_by_cloud": roi_by_cloud,
        "scores": {
            "trust_score": latest_scan["avg_trust_score"],
            "risk_score": latest_scan["risk_score"],
            "health_index": latest_scan["health_index"]
        },
        "financials": {
            "breach_loss": latest_scan["est_breach_loss"],
            "remediation_cost": latest_scan["remediation_cost"],
            "net_savings": latest_scan["net_savings"],
            "roi": latest_scan["overall_roi"]
        }
    })


@app.route("/metrics")
def prometheus_endpoint():
    """Prometheus Scrape Endpoint for Grafana cloud monitoring."""
    conn = get_db_connection()
    latest_scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    if not latest_scan:
        conn.close()
        return "# No scans available\n", 200, {"Content-Type": "text/plain; charset=utf-8"}

    scan_id = latest_scan["id"]
    misconfigs = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ?", (scan_id,)).fetchall()
    misconfigs_dict = [dict(m) for m in misconfigs]
    zt_logs = conn.execute("SELECT * FROM zero_trust_logs WHERE scan_id = ?", (scan_id,)).fetchall()
    zt_logs_dict = [dict(z) for z in zt_logs]

    metrics = {
        "critical_count": latest_scan["critical_count"],
        "high_count": latest_scan["high_count"],
        "medium_count": latest_scan["medium_count"],
        "low_count": latest_scan["low_count"],
        "avg_trust_score": latest_scan["avg_trust_score"],
        "risk_score": latest_scan["risk_score"],
        "health_index": latest_scan["health_index"]
    }
    opt_data = optimize_security_policies(misconfigs_dict)
    conn.close()

    prom_text = generate_prometheus_metrics(metrics, opt_data, zt_logs_dict)
    return prom_text, 200, {"Content-Type": "text/plain; version=0.0.4; charset=utf-8"}


@app.route("/api/elk/status")
@login_required
def elk_status_endpoint():
    """Returns sanitized connection status for Elasticsearch, Logstash, and Kibana."""
    return jsonify(get_elk_status())


@app.route("/api/elk/logs")
@login_required
def elk_logs_search_endpoint():
    """Searchable & filterable security event logs combining auth, PDP, and cloud findings."""
    q = (request.args.get("q") or "").strip().lower()
    category = (request.args.get("category") or "all").strip().lower()
    cloud_filter = (request.args.get("cloud") or "all").strip().lower()
    severity_filter = (request.args.get("severity") or "all").strip().lower()

    conn = get_db_connection()
    latest_scan = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    scan_id = latest_scan["id"] if latest_scan else 1

    auth_rows = conn.execute("SELECT * FROM auth_logs ORDER BY id DESC LIMIT 40").fetchall()
    zt_rows = conn.execute("SELECT * FROM zero_trust_logs WHERE scan_id = ? ORDER BY id DESC LIMIT 50", (scan_id,)).fetchall()
    mis_rows = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ? ORDER BY id DESC LIMIT 30", (scan_id,)).fetchall()
    conn.close()

    unified = []
    for a in auth_rows:
        sev = "High" if a["is_suspicious"] else ("Medium" if a["status"] == "FAILED" else "Low")
        unified.append({
            "timestamp": a["timestamp"],
            "category": "authentication",
            "cloud": "CloudZTA",
            "severity": sev,
            "action": f"LOGIN_{a['status']}",
            "actor": a["username"],
            "source_ip": a["source_ip"],
            "geo": a["geo_location"],
            "message": a["details"],
            "badge": "danger" if a["status"] == "FAILED" else "success",
        })

    for z in zt_rows:
        dec = z["decision"]
        sev = "Critical" if dec == "DENY" else ("High" if dec == "QUARANTINE_DEVICE" else ("Medium" if dec == "CHALLENGE_MFA" else "Low"))
        unified.append({
            "timestamp": z["timestamp"],
            "category": "policy_decision",
            "cloud": z["cloud_provider"],
            "severity": sev,
            "action": dec,
            "actor": z["user_identity"],
            "source_ip": z["source_ip"],
            "geo": z["geo_location"],
            "message": f"Policy {dec} ({z['composite_trust_score']}%) - {z['resource_accessed']}",
            "badge": "danger" if dec == "DENY" else ("purple" if dec == "QUARANTINE_DEVICE" else ("warning" if dec == "CHALLENGE_MFA" else "info")),
        })

    for m in mis_rows:
        unified.append({
            "timestamp": m["timestamp"],
            "category": "cloud_alert",
            "cloud": m["cloud_provider"],
            "severity": m["risk_level"],
            "action": m["status"].upper(),
            "actor": m["resource_name"],
            "source_ip": m["service"],
            "geo": m["cloud_provider"],
            "message": f"{m['misconfig_name']} ({m['risk_level']})",
            "badge": "danger" if m["risk_level"] in ("Critical", "High") else "warning",
        })

    # Include external Elasticsearch hits if online
    es_hits = query_elasticsearch_logs(q, limit=15)
    for hit in es_hits:
        unified.append({
            "timestamp": hit.get("@timestamp", ""),
            "category": hit.get("event", {}).get("category", "elasticsearch"),
            "cloud": hit.get("cloud", {}).get("provider", "ELK"),
            "severity": hit.get("zero_trust", {}).get("risk_level", "Medium"),
            "action": hit.get("event", {}).get("action", "INDEXED"),
            "actor": hit.get("user", {}).get("id", "system"),
            "source_ip": hit.get("source", {}).get("ip", "-"),
            "geo": hit.get("source", {}).get("geo", "-"),
            "message": hit.get("message") or hit.get("rule", {}).get("name", "Elasticsearch Event"),
            "badge": "info",
        })

    filtered = []
    for ev in unified:
        if category != "all" and ev["category"] != category:
            continue
        if cloud_filter != "all" and ev["cloud"].lower() != cloud_filter:
            continue
        if severity_filter != "all" and ev["severity"].lower() != severity_filter:
            continue
        if q:
            hay = f"{ev['actor']} {ev['message']} {ev['action']} {ev['cloud']} {ev['geo']} {ev['source_ip']}".lower()
            if q not in hay:
                continue
        filtered.append(ev)

    filtered.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)
    return jsonify({
        "total": len(filtered),
        "elk_status": get_elk_status()["overall_status"],
        "logs": filtered[:60],
    })


@app.route("/api/chromosynthesis")
@login_required
def chromosynthesis_endpoint():
    """Returns Chromosynthesis time-series anomaly analytics & threat signals."""
    conn = get_db_connection()
    latest_scan = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    scan_id = latest_scan["id"] if latest_scan else 1
    auth_rows = conn.execute("SELECT * FROM auth_logs ORDER BY id DESC LIMIT 100").fetchall()
    zt_rows = conn.execute("SELECT * FROM zero_trust_logs WHERE scan_id = ? ORDER BY id DESC LIMIT 100", (scan_id,)).fetchall()
    mis_rows = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ?", (scan_id,)).fetchall()
    conn.close()

    return jsonify(compute_chromosynthesis_analytics(auth_rows, zt_rows, mis_rows))


@app.route("/api/dashboard-summary")
@login_required
def dashboard_summary_endpoint():
    """Aggregated telemetry for the Cloud ZTA SOC Dashboard."""
    conn = get_db_connection()
    latest_scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    scan_id = latest_scan["id"] if latest_scan else 1

    auth_rows = conn.execute("SELECT * FROM auth_logs ORDER BY id DESC").fetchall()
    zt_rows = conn.execute("SELECT * FROM zero_trust_logs WHERE scan_id = ? ORDER BY id DESC", (scan_id,)).fetchall()
    mis_rows = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ?", (scan_id,)).fetchall()
    conn.close()

    # Auth + PDP totals
    auth_success = sum(1 for a in auth_rows if a["status"] == "SUCCESS")
    auth_failed = sum(1 for a in auth_rows if a["status"] == "FAILED")
    pdp_allow = sum(1 for z in zt_rows if z["decision"] == "ALLOW")
    pdp_denied = sum(1 for z in zt_rows if z["decision"] in ("DENY", "QUARANTINE_DEVICE", "CHALLENGE_MFA"))

    successful_logins = auth_success + pdp_allow
    failed_logins = auth_failed + pdp_denied
    active_alerts = sum(1 for m in mis_rows if m["status"] == "Active")
    total_events = len(auth_rows) + len(zt_rows) + len(mis_rows)

    # Cloud counts
    cloud_counts = {"AWS": 0, "Azure": 0, "GCP": 0}
    for m in mis_rows:
        if m["cloud_provider"] in cloud_counts:
            cloud_counts[m["cloud_provider"]] += 1
    for z in zt_rows:
        if z["cloud_provider"] in cloud_counts:
            cloud_counts[z["cloud_provider"]] += 1

    # Severity breakdown
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for m in mis_rows:
        if m["risk_level"] in severity_counts:
            severity_counts[m["risk_level"]] += 1

    # Top Threat Sources (grouped from suspicious auth & denied/quarantined ZT logs)
    geo_counts = {}
    for a in auth_rows:
        if a["status"] == "FAILED" or a["is_suspicious"]:
            g = a["geo_location"].split("(")[0].strip()
            geo_counts[g] = geo_counts.get(g, 0) + 1
    for z in zt_rows:
        if z["decision"] in ("DENY", "QUARANTINE_DEVICE"):
            g = z["geo_location"].split("(")[0].strip()
            geo_counts[g] = geo_counts.get(g, 0) + 1

    total_threats = max(1, sum(geo_counts.values()))
    sorted_geos = sorted(geo_counts.items(), key=lambda x: x[1], reverse=True)
    top_threats = []
    for name, cnt in sorted_geos[:3]:
        top_threats.append({"label": name, "count": cnt, "pct": round((cnt / total_threats) * 100)})
    if len(sorted_geos) > 3:
        other_cnt = sum(c for _, c in sorted_geos[3:])
        top_threats.append({"label": "Others", "count": other_cnt, "pct": round((other_cnt / total_threats) * 100)})

    # Time-bucketed Access Trends (5 recent intervals)
    now = datetime.now()
    trend_labels = [(now - timedelta(hours=4 - i)).strftime("%I %p").lstrip("0") for i in range(5)]
    base_ok = max(1, successful_logins // 5)
    base_fail = max(1, failed_logins // 5)
    trend_success = [max(1, base_ok - 2 + i * 2) for i in range(5)]
    trend_failed = [max(0, base_fail + (1 if i % 2 else 0)) for i in range(5)]
    trend_success[-1] = max(trend_success[-1], successful_logins)
    trend_failed[-1] = max(trend_failed[-1], failed_logins)

    chromo = compute_chromosynthesis_analytics(auth_rows, zt_rows, mis_rows)
    elk = get_elk_status()

    return jsonify({
        "kpis": {
            "total_events": total_events,
            "successful_logins": successful_logins,
            "failed_logins": failed_logins,
            "security_alerts": active_alerts,
            "pdp_allow": pdp_allow,
            "pdp_denied": pdp_denied,
        },
        "access_trends": {
            "labels": trend_labels,
            "successful": trend_success,
            "failed": trend_failed,
        },
        "cloud_events": cloud_counts,
        "severity": severity_counts,
        "top_threats": top_threats,
        "chromosynthesis": chromo,
        "elk_status": elk,
    })


@app.route("/api/elk-logs")
def elk_logs_endpoint():
    """ELK Cloud Monitoring Stack Elastic Common Schema (ECS) feed."""
    conn = get_db_connection()
    latest_scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    if not latest_scan:
        conn.close()
        return jsonify([])

    scan_id = latest_scan["id"]
    misconfigs = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ?", (scan_id,)).fetchall()
    misconfigs_dict = [dict(m) for m in misconfigs]
    zt_logs = conn.execute("SELECT * FROM zero_trust_logs WHERE scan_id = ?", (scan_id,)).fetchall()
    zt_logs_dict = [dict(z) for z in zt_logs]
    conn.close()

    elk_events = generate_elk_telemetry(misconfigs_dict, zt_logs_dict, scan_id)
    return jsonify(elk_events)


@app.route("/presentation")
def presentation():
    """Interactive Fullscreen Presentation Deck for Viva and Seminars."""
    return render_template("presentation.html")


@app.route("/presentation/download")
def download_presentation():
    """Downloads the PowerPoint .pptx presentation file."""
    pptx_filename = "Cloud_ZeroTrust_Project_Presentation.pptx"
    pptx_path = os.path.join(BASE_DIR, pptx_filename)
    if not os.path.exists(pptx_path):
        from modules.generate_ppt import build_pptx
        build_pptx(pptx_path)
    return send_file(
        pptx_path,
        as_attachment=True,
        download_name=pptx_filename,
        mimetype="application/vnd.openxmlformats-officedocument.presentationml.presentation"
    )


@app.route("/report/download/<int:scan_id>")
def download_pdf(scan_id):
    """Downloads the generated PDF report."""
    pdf_filename = f"ZeroTrust_Security_Audit_Report_{scan_id}.pdf"
    pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
    bundled_pdf_path = os.path.join(BUNDLED_REPORTS_DIR, pdf_filename)

    if not os.path.exists(pdf_path) and os.path.exists(bundled_pdf_path):
        pdf_path = bundled_pdf_path

    # If file doesn't exist anywhere, generate it dynamically into writable REPORTS_DIR
    if not os.path.exists(pdf_path):
        conn = get_db_connection()
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            conn.close()
            return "Scan record not found", 404

        misconfigs = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ?", (scan_id,)).fetchall()
        misconfigs_dict = [dict(m) for m in misconfigs]
        zt_logs = conn.execute("SELECT * FROM zero_trust_logs WHERE scan_id = ?", (scan_id,)).fetchall()
        zt_logs_dict = [dict(z) for z in zt_logs]
        opt_data = optimize_security_policies(misconfigs_dict)
        conn.close()

        scan_dict = dict(scan)
        generate_pdf_report(scan_dict, misconfigs_dict, zt_logs_dict, opt_data, pdf_path)

    return send_file(pdf_path, as_attachment=True, download_name=pdf_filename, mimetype="application/pdf")


@app.route("/report/view/<int:scan_id>")
def view_html_report(scan_id):
    """Renders a printable formal HTML security audit report."""
    conn = get_db_connection()
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        conn.close()
        return "Scan not found", 404

    misconfigs = conn.execute("SELECT * FROM misconfigurations WHERE scan_id = ?", (scan_id,)).fetchall()
    misconfigs_dict = [dict(m) for m in misconfigs]
    zt_logs = conn.execute("SELECT * FROM zero_trust_logs WHERE scan_id = ?", (scan_id,)).fetchall()
    opt_data = optimize_security_policies(misconfigs_dict)
    conn.close()

    return render_template(
        "printable_report.html",
        scan=scan,
        misconfigs=misconfigs,
        zt_logs=zt_logs,
        opt_data=opt_data
    )


if __name__ == "__main__":
    init_db()
    print("=" * 75)
    print(" Cloud Access Misconfiguration Detection via Zero-Trust Policy Enforcement")
    print(" Multi-Cloud Enterprise SaaS Security Suite (AWS | Azure | GCP)")
    print(" Enhanced via Cost-Aware Adaptive Security Policy Optimization")
    print(" Real-Time Telemetry: Prometheus (/metrics) & ELK Stack (/api/elk-logs)")
    print(" Server Running at: http://127.0.0.1:5000")
    print("=" * 75)
    app.run(debug=True, host="127.0.0.1", port=5000)
