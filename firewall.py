import re
import time

from flask import abort, request

MAX_REQUESTS, WINDOW = 60, 60
BLOCKED_AGENTS = re.compile(r"(?i)(sqlmap|nikto|masscan|dirbuster|gobuster|wpscan|hydra|acunetix)")
_hits = {}


def init_firewall(app):
    @app.before_request
    def protect():
        if request.path.startswith("/static/"):
            return
        if BLOCKED_AGENTS.search(request.headers.get("User-Agent", "")):
            abort(403)
        now, ip = time.time(), request.remote_addr or "?"
        if len(_hits) > 10000:
            _hits.clear()
        recent = [t for t in _hits.get(ip, []) if now - t < WINDOW]
        if len(recent) >= MAX_REQUESTS:
            abort(429)
        _hits[ip] = recent + [now]

    @app.after_request
    def headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        return resp
