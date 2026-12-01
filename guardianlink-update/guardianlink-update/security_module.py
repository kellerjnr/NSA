"""
security_module.py  -  Security hardening for GuardianLink NG
=============================================================

Plugs into app.py with one line:   init_security(app)

WHAT IT ADDS (each part is explained in docs/02_SECURITY_EXPLAINED.md)
  1. Session hardening  : 30-minute inactivity timeout, Secure cookies in production
  2. Security headers   : stop clickjacking, content sniffing, caching of private pages
  3. CSRF protection    : blocks forged form/fetch submissions from other websites.
                          It injects the token automatically, so your existing
                          templates do NOT need to be edited.
  4. Rate limiting      : slows down password guessing and abuse of face search
  5. Encryption helpers : encrypt_bytes / decrypt_bytes, used for stored face pictures
                          and MFA secrets

ENVIRONMENT VARIABLES
  PRODUCTION=1            turn on production-only protections (Secure cookies, HSTS)
  CSRF_ENABLED=0          switch CSRF off (debugging only)
  DATA_ENCRYPTION_KEY     any long random string; used to derive the encryption key.
                          If missing, SECRET_KEY is used instead.
                          WARNING: if you change this key, data encrypted with the
                          old key can no longer be read.
"""

import base64
import hashlib
import hmac
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import timedelta

from cryptography.fernet import Fernet
from flask import current_app, jsonify, request, session

IS_PRODUCTION = os.environ.get("PRODUCTION", "0") == "1"
CSRF_ENABLED = os.environ.get("CSRF_ENABLED", "1") == "1"
SESSION_MINUTES = 30

# Path -> (max attempts, window in seconds). Applied to POST requests only.
RATE_RULES = {
    "/login": (10, 60),
    "/forgot-password": (5, 600),
    "/register": (10, 3600),
    "/mfa/verify": (8, 300),
    "/face/enroll": (15, 600),
    "/face/identify": (30, 600),
    "/face/live": (120, 60),      # about one video frame every 1.2 s, with headroom
}


# --------------------------------------------------------------------------- #
# 1. ENCRYPTION HELPERS
# --------------------------------------------------------------------------- #
_MAGIC = b"ENC1:"   # marks data that is encrypted, so old unencrypted data still works


def _fernet():
    """Build the encryption tool from a secret. Fernet = AES-128 + integrity check."""
    secret = os.environ.get("DATA_ENCRYPTION_KEY") or current_app.config["SECRET_KEY"]
    key = base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())
    return Fernet(key)


def encrypt_bytes(data):
    """Encrypt bytes. Output starts with ENC1: so we can recognise it later."""
    return _MAGIC + _fernet().encrypt(data)


def decrypt_bytes(blob):
    """
    Decrypt bytes made by encrypt_bytes. If `blob` was stored before encryption
    existed (no ENC1: marker) it is returned unchanged, so old rows keep working.
    """
    blob = bytes(blob)
    if not blob.startswith(_MAGIC):
        return blob
    return _fernet().decrypt(blob[len(_MAGIC):])


# --------------------------------------------------------------------------- #
# 2. RATE LIMITING  (in memory: fine for one server; use Redis for several)
# --------------------------------------------------------------------------- #
_hits = defaultdict(deque)


def allow(key, limit, window, now=None):
    """Return True if `key` has made fewer than `limit` attempts in the last `window` seconds."""
    now = time.time() if now is None else now
    queue = _hits[key]
    while queue and queue[0] <= now - window:       # forget attempts outside the window
        queue.popleft()
    if len(queue) >= limit:
        return False
    queue.append(now)
    return True


def client_ip():
    """Best-effort caller address (Render puts the real one in X-Forwarded-For)."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    return (forwarded.split(",")[0].strip() if forwarded else request.remote_addr) or "unknown"


# --------------------------------------------------------------------------- #
# 3. CSRF
# --------------------------------------------------------------------------- #
def csrf_token():
    """One random token per browser session, created on first use."""
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


# Small script added to every page. It (a) puts the token into every POST form and
# (b) adds it as a header to every fetch()/XMLHttpRequest that is not a GET.
_CSRF_SCRIPT = """<script>(function(){var T="__TOKEN__";
function fix(){document.querySelectorAll('form').forEach(function(f){
 if((f.getAttribute('method')||'').toLowerCase()==='post'&&!f.querySelector('input[name=csrf_token]')){
  var i=document.createElement('input');i.type='hidden';i.name='csrf_token';i.value=T;f.appendChild(i);}});}
document.addEventListener('DOMContentLoaded',fix);document.addEventListener('submit',fix,true);
var of=window.fetch;window.fetch=function(u,o){o=o||{};var m=(o.method||'GET').toUpperCase();
 if(m!=='GET'&&m!=='HEAD'){var h=new Headers(o.headers||{});h.set('X-CSRF-Token',T);o.headers=h;}
 return of.call(this,u,o);};
var xo=XMLHttpRequest.prototype.open,xs=XMLHttpRequest.prototype.send;
XMLHttpRequest.prototype.open=function(m){this._m=m;return xo.apply(this,arguments);};
XMLHttpRequest.prototype.send=function(){if(this._m&&this._m.toUpperCase()!=='GET'){this.setRequestHeader('X-CSRF-Token',T);}return xs.apply(this,arguments);};
})();</script>"""


# --------------------------------------------------------------------------- #
# 4. THE PLUG-IN
# --------------------------------------------------------------------------- #
def init_security(app):
    """Attach all protections to the Flask app."""

    # --- session cookie settings ---
    app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION      # cookie only over HTTPS in production
    app.config["SESSION_COOKIE_HTTPONLY"] = True             # JavaScript cannot read the cookie
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=SESSION_MINUTES)

    @app.before_request
    def harden_session():
        # A "permanent" session expires 30 minutes after the LAST request (idle timeout).
        if session.get("user_id"):
            session.permanent = True

    @app.before_request
    def rate_limit():
        if request.method != "POST" or request.path not in RATE_RULES:
            return None
        limit, window = RATE_RULES[request.path]
        keys = [f"{request.path}|ip|{client_ip()}"]
        if request.path == "/login":                          # also count per email address
            keys.append(f"{request.path}|email|{request.form.get('email', '').strip().lower()}")
        if session.get("user_id"):                            # and per signed-in user
            keys.append(f"{request.path}|user|{session['user_id']}")
        if not all([allow(k, limit, window) for k in keys]):
            message = "Too many attempts. Please wait a few minutes and try again."
            if request.is_json:
                return jsonify(ok=False, message=message), 429
            return message, 429, {"Retry-After": str(window)}
        return None

    @app.before_request
    def csrf_protect():
        if not CSRF_ENABLED or request.method in {"GET", "HEAD", "OPTIONS"}:
            return None
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
        expected = session.get("_csrf", "")
        if not sent or not expected or not hmac.compare_digest(sent.encode("utf-8"), expected.encode("utf-8")):
            message = "Security check failed (CSRF). Refresh the page and try again."
            if request.is_json or request.headers.get("X-CSRF-Token") is not None:
                return jsonify(ok=False, message=message), 400
            return message, 400
        return None

    @app.after_request
    def secure_response(response):
        if session.get("user_id"):
            session.permanent = True          # also covers the very request that signed the user in
        # --- headers ---
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")   # map tile servers need to see your site's address
        response.headers.setdefault("Permissions-Policy", "camera=(self), geolocation=(self), microphone=()")
        if IS_PRODUCTION:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

        # --- HTML pages only: no caching when signed in, and inject the CSRF script ---
        if response.mimetype == "text/html" and not response.direct_passthrough:
            if session.get("user_id"):
                response.headers["Cache-Control"] = "no-store"
            if CSRF_ENABLED:
                html = response.get_data(as_text=True)
                if "csrf-inject" not in html:
                    script = _CSRF_SCRIPT.replace("__TOKEN__", csrf_token()).replace("<script>", '<script id="csrf-inject">', 1)
                    marker = "</head>" if "</head>" in html else "</body>"
                    if marker in html:
                        response.set_data(html.replace(marker, script + marker, 1))
        return response
