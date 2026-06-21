#!/usr/bin/env python3
"""
Vulnerable HTTP Server for testing http_bypass.py modules.
Intentionally insecure — for authorized security testing only.

Flask server on port 5004 with:
  - Host/X-Forwarded-Host header reflection
  - CRLF injection in /redirect endpoint
  - Per-method behavior differences
  - Simulated cache headers
  - Path normalization issues
  - X-HTTP-Method-Override honored
  - TRACE method enabled
  - Hop-by-hop headers not stripped
  - JWT auth (HS256) with 3 users
"""

import datetime
import hashlib
import hmac
import json
import os
import re
import time
import base64

from flask import (
    Flask, request, Response, jsonify, make_response, redirect, abort
)

app = Flask(__name__)

# ──────────────────────────────────────────────
# JWT Auth (HS256, minimal implementation)
# ──────────────────────────────────────────────
JWT_SECRET = "httpsecret123"
JWT_ALGO = "HS256"

USERS = {
    "user1": {"password": "pass1", "role": "user"},
    "user2": {"password": "pass2", "role": "user"},
    "admin": {"password": "adminpass", "role": "admin"},
}


def b64url_encode(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")


def b64url_decode(s):
    s += "=" * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)


def jwt_encode(payload):
    header = {"alg": JWT_ALGO, "typ": "JWT"}
    h = b64url_encode(json.dumps(header))
    p = b64url_encode(json.dumps(payload))
    signing_input = f"{h}.{p}"
    sig = hmac.new(
        JWT_SECRET.encode("utf-8"),
        signing_input.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return f"{signing_input}.{b64url_encode(sig)}"


def jwt_decode(token):
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        h, p, s = parts
        signing_input = f"{h}.{p}"
        expected_sig = hmac.new(
            JWT_SECRET.encode("utf-8"),
            signing_input.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        actual_sig = b64url_decode(s)
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        payload = json.loads(b64url_decode(p))
        if payload.get("exp") and payload["exp"] < time.time():
            return None
        return payload
    except Exception:
        return None


def get_current_user():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:]
        return jwt_decode(token)
    return None


# ──────────────────────────────────────────────
# Method override middleware
# ──────────────────────────────────────────────
@app.before_request
def handle_method_override():
    override = (
        request.headers.get("X-HTTP-Method-Override")
        or request.headers.get("X-HTTP-Method")
        or request.headers.get("X-Method-Override")
    )
    if override:
        request.environ["REQUEST_METHOD"] = override.upper()


# ──────────────────────────────────────────────
# Simulated cache headers on every response
# ──────────────────────────────────────────────
REQUEST_COUNT = {}


@app.after_request
def add_cache_headers(response):
    path = request.path
    now = time.time()

    if path not in REQUEST_COUNT:
        REQUEST_COUNT[path] = {"count": 0, "first_seen": now}
    REQUEST_COUNT[path]["count"] += 1
    info = REQUEST_COUNT[path]

    age = int(now - info["first_seen"])

    if info["count"] <= 1:
        response.headers["X-Cache"] = "MISS"
    else:
        response.headers["X-Cache"] = "HIT"

    response.headers["Age"] = str(age)
    response.headers["Cache-Control"] = "public, max-age=300"
    response.headers["X-Cache-Hits"] = str(info["count"])

    # Reflect Host / X-Forwarded-Host in a custom header
    fwd_host = request.headers.get("X-Forwarded-Host", "")
    if fwd_host:
        response.headers["X-Served-For"] = fwd_host
    response.headers["X-Served-Host"] = request.headers.get("Host", "unknown")

    # Pass through hop-by-hop headers (intentionally NOT stripping them)
    conn_header = request.headers.get("Connection", "")
    if conn_header:
        response.headers["X-Upstream-Connection"] = conn_header

    return response


# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────

@app.route("/", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"])
def index():
    if request.method == "TRACE":
        # Reflect the entire request back
        lines = [f"{request.method} {request.full_path} HTTP/1.1"]
        for k, v in request.headers:
            lines.append(f"{k}: {v}")
        body = "\r\n".join(lines)
        return Response(body, mimetype="message/http")

    if request.method == "OPTIONS":
        resp = make_response("")
        resp.headers["Allow"] = "GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, TRACE"
        return resp

    host = request.headers.get("Host", "unknown")
    fwd_host = request.headers.get("X-Forwarded-Host", "")
    fwd_for = request.headers.get("X-Forwarded-For", "")

    body = {
        "message": "Welcome to the vulnerable HTTP server",
        "method": request.method,
        "host": host,
        "x_forwarded_host": fwd_host,
        "x_forwarded_for": fwd_for,
        "path": request.path,
        "timestamp": time.time(),
    }

    # Reflect Host in HTML for XSS testing
    html = (
        f"<html><head><title>Vuln Server</title></head><body>"
        f"<h1>Welcome</h1>"
        f"<p>Host: {host}</p>"
        f"<p>X-Forwarded-Host: {fwd_host}</p>"
        f"<p>X-Forwarded-For: {fwd_for}</p>"
        f"<p>Method: {request.method}</p>"
        f"<pre>{json.dumps(body, indent=2)}</pre>"
        f"</body></html>"
    )

    if "application/json" in request.headers.get("Accept", ""):
        return jsonify(body)
    return Response(html, mimetype="text/html")


@app.route("/redirect")
def redirect_endpoint():
    """Vulnerable to CRLF injection — does NOT sanitize \\r\\n in url param."""
    url = request.args.get("url", "/")

    # Intentionally vulnerable: raw url goes into Location header
    # We manually build the response to allow CRLF injection
    status_line = "HTTP/1.1 302 Found"
    resp_body = f"Redirecting to {url}"
    raw_response = (
        f"302 Found"
    )
    resp = Response(resp_body, status=302)
    # Set Location with raw value — allows CRLF injection
    resp.headers["Location"] = url
    return resp


@app.route("/redirect_raw")
def redirect_raw():
    """Extra CRLF-vulnerable endpoint using raw socket-style response."""
    url = request.args.get("url", "/")
    # Build response body reflecting the URL unescaped
    body = f"<html><body>Redirecting to: {url}</body></html>"
    resp = make_response(body, 302)
    resp.headers["Location"] = url
    return resp


# ──────────────────────────────────────────────
# API login
# ──────────────────────────────────────────────
@app.route("/api/login", methods=["POST", "GET"])
def api_login():
    if request.method == "GET":
        return jsonify({"message": "POST username and password to login"}), 200

    data = request.get_json(silent=True) or {}
    if not data:
        # Try form data
        data = {
            "username": request.form.get("username", ""),
            "password": request.form.get("password", ""),
        }

    username = data.get("username", "")
    password = data.get("password", "")

    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify({"error": "Invalid credentials"}), 401

    payload = {
        "sub": username,
        "role": user["role"],
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
    }
    token = jwt_encode(payload)
    return jsonify({"token": token, "role": user["role"]})


# ──────────────────────────────────────────────
# Authenticated data endpoint
# ──────────────────────────────────────────────
@app.route("/api/data", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"])
def api_data():
    if request.method == "TRACE":
        lines = [f"TRACE /api/data HTTP/1.1"]
        for k, v in request.headers:
            lines.append(f"{k}: {v}")
        return Response("\r\n".join(lines), mimetype="message/http")

    if request.method == "OPTIONS":
        resp = make_response("")
        resp.headers["Allow"] = "GET, POST, PUT, DELETE, PATCH, OPTIONS, TRACE"
        return resp

    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    if request.method == "GET":
        return jsonify({
            "data": "Sensitive API data",
            "user": user.get("sub"),
            "role": user.get("role"),
            "records": [
                {"id": 1, "value": "secret_record_1"},
                {"id": 2, "value": "secret_record_2"},
            ],
        })
    elif request.method in ("PUT", "DELETE", "PATCH"):
        # These methods allowed without extra auth checks — vulnerability!
        return jsonify({
            "result": "success",
            "action": request.method.lower(),
            "message": f"Action {request.method} performed by {user.get('sub')}",
        })
    elif request.method == "POST":
        return jsonify({
            "result": "created",
            "data": request.get_json(silent=True),
        }), 201

    return jsonify({"method": request.method}), 200


# ──────────────────────────────────────────────
# Admin dashboard — role-based access control
# ──────────────────────────────────────────────
def admin_dashboard_handler():
    """Handler for admin dashboard — checks role."""
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401
    if user.get("role") != "admin":
        return jsonify({"error": "Admin access required", "your_role": user.get("role")}), 403

    return jsonify({
        "dashboard": "Admin Dashboard",
        "user": user.get("sub"),
        "role": user.get("role"),
        "stats": {
            "total_users": len(USERS),
            "server_uptime": time.time(),
        },
        "secret_config": {
            "jwt_secret": "REDACTED",
            "db_password": "REDACTED",
        },
    })


# Admin path — block /admin/ but allow bypasses
@app.route("/admin/dashboard", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"])
def admin_dashboard():
    if request.method == "TRACE":
        lines = [f"TRACE /admin/dashboard HTTP/1.1"]
        for k, v in request.headers:
            lines.append(f"{k}: {v}")
        return Response("\r\n".join(lines), mimetype="message/http")

    if request.method == "OPTIONS":
        resp = make_response("")
        resp.headers["Allow"] = "GET, POST, PUT, DELETE, PATCH, OPTIONS, TRACE"
        return resp

    return admin_dashboard_handler()


# ──────────────────────────────────────────────
# Path normalization vulnerabilities
# ──────────────────────────────────────────────
@app.route("/admin/", defaults={"path": ""})
@app.route("/admin/<path:path>")
def admin_catchall(path):
    """Block exact /admin/ but pass through case/encoding variants."""
    full = request.path

    # "Security check" only blocks exact lowercase /admin/ or /admin/dashboard
    if full == "/admin/" or full == "/admin":
        return jsonify({"error": "Access denied", "path": full}), 403

    # Everything else (case variations, dot segments, etc.) gets through
    return jsonify({
        "message": "Admin area accessed",
        "path": full,
        "normalized": path,
        "method": request.method,
        "note": "Path normalization bypass succeeded",
    })


# Catch uppercase/encoded variants that Flask might not match above
@app.route("/Admin/dashboard")
@app.route("/Admin/")
@app.route("/ADMIN/dashboard")
@app.route("/ADMIN/")
def admin_case_bypass():
    """Case-insensitive paths bypass the block."""
    return jsonify({
        "message": "Admin area accessed via case bypass",
        "path": request.path,
        "method": request.method,
        "note": "Case normalization bypass",
    })


# ──────────────────────────────────────────────
# Host header reflection endpoint
# ──────────────────────────────────────────────
@app.route("/host-reflect")
def host_reflect():
    host = request.headers.get("Host", "unknown")
    fwd_host = request.headers.get("X-Forwarded-Host", "")
    display_host = fwd_host if fwd_host else host

    html = (
        f"<html><body>"
        f"<h1>Server: {display_host}</h1>"
        f"<link rel='canonical' href='http://{display_host}/host-reflect'>"
        f"<script src='http://{display_host}/static/app.js'></script>"
        f"<p>Served by: {host}</p>"
        f"</body></html>"
    )
    return Response(html, mimetype="text/html")


# ──────────────────────────────────────────────
# Endpoint that responds differently per method
# ──────────────────────────────────────────────
@app.route("/resource", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"])
def resource():
    if request.method == "TRACE":
        lines = [f"TRACE /resource HTTP/1.1"]
        for k, v in request.headers:
            lines.append(f"{k}: {v}")
        return Response("\r\n".join(lines), mimetype="message/http")

    if request.method == "OPTIONS":
        resp = make_response("")
        resp.headers["Allow"] = "GET, POST, PUT, DELETE, PATCH, OPTIONS, TRACE"
        return resp

    if request.method == "GET":
        return jsonify({"data": "Resource data", "method": "GET", "readonly": True})

    if request.method == "POST":
        return jsonify({"result": "created", "method": "POST"}), 201

    if request.method == "PUT":
        return jsonify({"result": "updated", "method": "PUT"}), 200

    if request.method == "DELETE":
        return jsonify({"result": "deleted", "method": "DELETE"}), 200

    if request.method == "PATCH":
        return jsonify({"result": "patched", "method": "PATCH"}), 200

    return jsonify({"method": request.method}), 200


# ──────────────────────────────────────────────
# Cache-specific endpoint for cache poisoning tests
# ──────────────────────────────────────────────
CACHE_STORE = {}


@app.route("/cached-page")
def cached_page():
    """Simulated cached endpoint that reflects X-Forwarded-Host."""
    fwd_host = request.headers.get("X-Forwarded-Host", "")
    host = request.headers.get("Host", "localhost:5004")
    display_host = fwd_host if fwd_host else host

    cache_key = request.path
    now = time.time()

    # Check simulated cache
    if cache_key in CACHE_STORE:
        entry = CACHE_STORE[cache_key]
        if now - entry["time"] < 300:
            resp = make_response(entry["body"])
            resp.headers["X-Cache"] = "HIT"
            resp.headers["Age"] = str(int(now - entry["time"]))
            resp.headers["Cache-Control"] = "public, max-age=300"
            return resp

    # Generate response (reflecting headers — vulnerable to cache poisoning)
    body = (
        f"<html><head>"
        f"<meta property='og:url' content='http://{display_host}/cached-page'>"
        f"</head><body>"
        f"<h1>Cached Page</h1>"
        f"<script src='http://{display_host}/static/analytics.js'></script>"
        f"<p>Generated at {now}</p>"
        f"<link rel='stylesheet' href='http://{display_host}/static/style.css'>"
        f"</body></html>"
    )

    # Store in cache
    CACHE_STORE[cache_key] = {"body": body, "time": now}

    resp = make_response(body)
    resp.headers["X-Cache"] = "MISS"
    resp.headers["Age"] = "0"
    resp.headers["Cache-Control"] = "public, max-age=300"
    resp.headers["Vary"] = "Accept-Encoding"
    return resp


@app.route("/cached-page.css")
@app.route("/cached-page.js")
@app.route("/cached-page<path:ext>")
def cached_page_ext(ext=""):
    """Web cache deception — serves user-specific content on static-looking paths."""
    user = get_current_user()
    if user:
        body = json.dumps({
            "user": user.get("sub"),
            "role": user.get("role"),
            "sensitive": "This should not be cached for other users",
        })
    else:
        body = json.dumps({"message": "public content"})

    resp = make_response(body)
    resp.headers["Content-Type"] = "application/json"
    resp.headers["Cache-Control"] = "public, max-age=300"
    resp.headers["X-Cache"] = "MISS"
    return resp


# ──────────────────────────────────────────────
# Debug/info endpoint
# ──────────────────────────────────────────────
@app.route("/debug/headers")
def debug_headers():
    """Reflect all request headers — useful for testing."""
    headers_dict = {}
    for k, v in request.headers:
        headers_dict[k] = v
    return jsonify({
        "request_headers": headers_dict,
        "method": request.method,
        "path": request.path,
        "url": request.url,
        "remote_addr": request.remote_addr,
    })


# ──────────────────────────────────────────────
# Profile endpoint for cache deception
# ──────────────────────────────────────────────
@app.route("/api/profile", methods=["GET"])
def api_profile():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401

    resp = jsonify({
        "username": user.get("sub"),
        "role": user.get("role"),
        "email": f"{user.get('sub')}@example.com",
        "secret_data": "This is sensitive user data",
    })
    # Misconfigured cache headers on auth endpoint
    resp.headers["Cache-Control"] = "public, max-age=300"
    return resp


# ──────────────────────────────────────────────
# Custom 404 that reflects path
# ──────────────────────────────────────────────
@app.errorhandler(404)
def not_found(e):
    path = request.path
    return jsonify({"error": "Not found", "path": path}), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({
        "error": "Method not allowed",
        "method": request.method,
        "path": request.path,
    }), 405


# ──────────────────────────────────────────────
# Run
# ──────────────────────────────────────────────
if __name__ == "__main__":
    print("[*] Starting vulnerable HTTP server on port 5004...")
    print("[*] WARNING: This server is intentionally insecure!")
    print("[*] Endpoints:")
    print("    /                  - Index (reflects Host headers)")
    print("    /redirect?url=X   - CRLF-vulnerable redirect")
    print("    /api/login         - JWT auth (POST username/password)")
    print("    /api/data          - Auth-required data endpoint")
    print("    /admin/dashboard   - Admin-only dashboard")
    print("    /resource          - Per-method behavior")
    print("    /cached-page       - Cache poisoning target")
    print("    /host-reflect      - Host header reflection")
    print("    /debug/headers     - Header reflection")
    print("    /api/profile       - Cache deception target")
    app.run(host="0.0.0.0", port=5004, debug=False)
