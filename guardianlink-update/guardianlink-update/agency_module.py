"""
agency_module.py  -  Verified agency access for GuardianLink NG
===============================================================

Plugs into app.py:
    scope = init_agency_module(app, db, User, Incident, SafetySession, login_required, current_user)

WHAT IT ADDS (explained line by line in docs/03_AGENCY_ACCESS_EXPLAINED.md)
  1. Verified agency accounts  : ONLY an administrator can create responder/agency accounts
  2. Multi-factor login (MFA)  : password + 6-digit code from an authenticator app (TOTP)
  3. Forced password change    : temporary passwords must be replaced at first login
  4. Least privilege           : an agency user sees only cases inside their assigned region
  5. Tamper-evident audit log  : every sensitive action is recorded in a hash chain
  6. Minimal secure SMS alerts : high-priority cases text responders "sign in to view",
                                 never the details or the location
  7. Deactivate / reset MFA    : admin controls for lost phones or people who leave

ENVIRONMENT VARIABLES
  REQUIRE_MFA=1|0     force MFA for responders/admins (default: on in production, off locally)
  TERMII_API_KEY      SMS provider key. If missing, SMS runs in DRY-RUN mode (prints only).
  TERMII_SENDER_ID    approved sender name (default GuardianLink)
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time
from datetime import datetime
from functools import wraps
from types import SimpleNamespace
from urllib import parse as urlparse
from urllib import request as urlrequest

from flask import flash, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from face_module import _FOOT, _HEAD            # reuse the same page frame
from security_module import IS_PRODUCTION, client_ip, decrypt_bytes, encrypt_bytes

AGENCY_ROLES = {"responder", "admin"}
REQUIRE_MFA = os.environ.get("REQUIRE_MFA", "1" if IS_PRODUCTION else "0") == "1"
HIGH_PRIORITY = {"Emergency SOS", "Kidnapping/abduction", "Armed robbery", "Violence"}
AGENCY_CHOICES = [
    "Nigerian Army", "Nigerian Police Force", "NSCDC", "DSS", "State security network",
    "Emergency agency (NEMA/SEMA)", "Community security partner", "Other",
]
GENESIS = "0" * 64                                # "previous hash" of the very first audit row


# --------------------------------------------------------------------------- #
# 1. PURE FUNCTIONS (no database - these are unit-tested on their own)
# --------------------------------------------------------------------------- #
# ---- TOTP (RFC 6238): the algorithm behind Google/Microsoft Authenticator ----
def new_totp_secret():
    """20 random bytes, written in base32 (the format authenticator apps expect)."""
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def totp_code(secret, step_index, digits=6):
    """
    The 6-digit code for one 30-second time step.
    HMAC-SHA1 of the step number, then 'dynamic truncation' picks 4 bytes -> number.
    """
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step_index), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def verify_totp(secret, code, last_step=0, now=None, window=1):
    """
    Check a code, allowing +-1 step (30 s) of clock drift.
    Returns the matching step number, or None.
    A code can be used only once: its step must be newer than `last_step`.
    """
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return None
    current = int((time.time() if now is None else now) // 30)
    for step in range(current - window, current + window + 1):
        if step > last_step and hmac.compare_digest(totp_code(secret, step), code):
            return step
    return None


def otpauth_uri(secret, email, issuer="GuardianLink NG"):
    """The link an authenticator app understands (for apps that can open it)."""
    label = urlparse.quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={urlparse.quote(issuer)}&digits=6&period=30"


# ---- audit hash chain ----
def audit_payload(created_at, actor_id, action, target, ip):
    return f"{created_at.isoformat()}|{actor_id or ''}|{action}|{target}|{ip}"


def chain_hash(prev_hash, payload):
    """Each entry's hash covers the previous entry's hash -> editing history breaks the chain."""
    return hashlib.sha256(f"{prev_hash}|{payload}".encode("utf-8")).hexdigest()


def first_broken_entry(rows):
    """
    `rows` = list of (id, prev_hash, entry_hash, payload) in id order.
    Returns the id of the first entry that does not fit the chain, or None if intact.
    """
    expected_prev = GENESIS
    for row_id, prev_hash, entry_hash, payload in rows:
        if prev_hash != expected_prev or chain_hash(prev_hash, payload) != entry_hash:
            return row_id
        expected_prev = entry_hash
    return None


# ---- region scope ----
def in_box(lat, lng, box):
    """box = (min_lat, max_lat, min_lng, max_lng); None bounds are ignored; box None = everywhere."""
    if not box:
        return True
    min_lat, max_lat, min_lng, max_lng = box
    if min_lat is not None and lat < min_lat: return False
    if max_lat is not None and lat > max_lat: return False
    if min_lng is not None and lng < min_lng: return False
    if max_lng is not None and lng > max_lng: return False
    return True


# ---- SMS ----
def normalize_ng_phone(raw):
    """08031234567 / +2348031234567 / 8031234567  ->  2348031234567, else None."""
    digits = re.sub(r"\D", "", raw or "")
    if digits.startswith("234") and len(digits) == 13: return digits
    if digits.startswith("0") and len(digits) == 11: return "234" + digits[1:]
    if len(digits) == 10: return "234" + digits
    return None


def responder_alert_text(case_id):
    """Deliberately minimal: no names, no place, no details (SMS is not private)."""
    return f"GuardianLink NG: new high-priority case #{case_id}. Sign in to view. Do not reply."


def trusted_contact_text(name):
    return f"GuardianLink NG: {name} triggered an emergency alert. Try to reach them; call 112 if you fear for their safety."


def send_sms(to, text):
    """
    Send one SMS through Termii. Without TERMII_API_KEY it only prints a dry-run line.
    Check Termii's current API documentation before going live.
    """
    api_key = os.environ.get("TERMII_API_KEY")
    if not api_key:
        print(f"[SMS dry-run] to ***{to[-4:]} ({len(text)} characters)")
        return "dry-run"
    payload = json.dumps({"to": to, "from": os.environ.get("TERMII_SENDER_ID", "GuardianLink"),
                          "sms": text, "type": "plain", "channel": "generic", "api_key": api_key}).encode()
    req = urlrequest.Request("https://api.ng.termii.com/api/sms/send", data=payload,
                             headers={"Content-Type": "application/json"})
    try:
        with urlrequest.urlopen(req, timeout=8) as reply:
            return f"sent ({reply.status})"
    except Exception as error:
        return f"failed ({type(error).__name__})"


def send_many(phones, text):
    for phone in phones:
        send_sms(phone, text)


# --------------------------------------------------------------------------- #
# 2. PAGE TEMPLATES
# --------------------------------------------------------------------------- #
_MFA_SETUP = """
<h3>Set up two-step login</h3>
<p>Agency accounts must use an authenticator app (Google Authenticator, Microsoft Authenticator, Authy).</p>
<ol>
  <li>In the app choose <strong>Add account &rarr; Enter a setup key</strong>.</li>
  <li>Account name: <code>{{ email }}</code>. Key (keep it private):
      <div class="p-2 my-2 bg-white border rounded"><code style="font-size:1.1rem;letter-spacing:2px">{{ secret }}</code></div></li>
  <li>Type the 6-digit code the app shows:</li>
</ol>
<form method="post" class="d-flex gap-2">
  <input name="code" class="form-control" inputmode="numeric" maxlength="7" autocomplete="one-time-code" required>
  <button class="btn btn-primary">Turn on</button>
</form>
<p class="small text-muted mt-3">Server time (UTC) when this page loaded: <strong>{{ server_time }}</strong>. Your phone's time must match within 30 seconds.</p>
<p class="small text-muted">Phone link (some apps): <a href="{{ uri }}">{{ uri[:40] }}...</a></p>
"""

_MFA_VERIFY = """
<h3>Enter your 6-digit code</h3>
<form method="post" class="d-flex gap-2" style="max-width:360px">
  <input name="code" class="form-control" inputmode="numeric" maxlength="7" autocomplete="one-time-code" autofocus required>
  <button class="btn btn-primary">Verify</button>
</form>
<p class="small text-muted mt-3">Lost your phone? Ask an administrator to reset your two-step login.</p>
"""

_PASSWORD = """
<h3>Change password</h3>
{% if forced %}<div class="alert alert-warning">You must replace your temporary password before continuing.</div>{% endif %}
<form method="post" style="max-width:420px">
  <label class="form-label">Current password</label><input type="password" name="current" class="form-control mb-2" required>
  <label class="form-label">New password (at least 12 characters)</label><input type="password" name="new" class="form-control mb-2" minlength="12" required>
  <label class="form-label">Repeat new password</label><input type="password" name="confirm" class="form-control mb-3" minlength="12" required>
  <button class="btn btn-primary">Update password</button>
</form>
"""

_AGENCIES = """
<h3>Agency accounts</h3>
<p class="text-muted small">Only administrators can create these accounts. Verify each person's identity and written authority first.</p>
<div class="table-responsive"><table class="table table-sm bg-white align-middle">
<tr><th>Name</th><th>Agency / unit</th><th>Region</th><th>MFA</th><th>Status</th><th></th></tr>
{% for p, u in rows %}
<tr><td>{{ u.full_name }}<br><span class="small text-muted">{{ u.email }}</span></td>
<td>{{ p.agency_name }}<br><span class="small text-muted">{{ p.unit or '' }}</span></td>
<td class="small">{% if p.min_lat is none and p.max_lat is none and p.min_lng is none and p.max_lng is none %}Nationwide
 {% else %}lat {{ p.min_lat }}..{{ p.max_lat }}<br>lng {{ p.min_lng }}..{{ p.max_lng }}{% endif %}</td>
<td>{{ 'On' if p.mfa_enabled else 'Off' }}</td>
<td>{{ 'Active' if p.is_active else 'Deactivated' }}</td>
<td class="text-nowrap">
 {% if u.id != me.id %}
 <form class="d-inline" method="post" action="{{ url_for('agency_toggle', profile_id=p.id) }}"><button class="btn btn-sm btn-outline-{{ 'danger' if p.is_active else 'success' }}">{{ 'Deactivate' if p.is_active else 'Reactivate' }}</button></form>
 <form class="d-inline" method="post" action="{{ url_for('agency_reset_mfa', profile_id=p.id) }}" onsubmit="return confirm('Reset two-step login for this person?');"><button class="btn btn-sm btn-outline-secondary">Reset MFA</button></form>
 {% endif %}
</td></tr>{% endfor %}
</table></div>

<h5 class="mt-4">Create a verified agency account</h5>
<form method="post" action="{{ url_for('agency_create') }}" class="row g-2 bg-white p-3 border rounded">
  <div class="col-md-6"><label class="form-label">Full name</label><input name="full_name" class="form-control" required></div>
  <div class="col-md-6"><label class="form-label">Official email</label><input type="email" name="email" class="form-control" required></div>
  <div class="col-md-6"><label class="form-label">Agency</label>
    <select name="agency_name" class="form-select">{% for a in agencies %}<option>{{ a }}</option>{% endfor %}</select></div>
  <div class="col-md-6"><label class="form-label">Unit / command</label><input name="unit" class="form-control"></div>
  <div class="col-md-6"><label class="form-label">Phone (for secure SMS alerts)</label><input name="phone" class="form-control" placeholder="08012345678"></div>
  <div class="col-md-6"><label class="form-label">Authority letter reference</label><input name="authority_ref" class="form-control" required></div>
  <div class="col-12"><label class="form-label">Region limit (bounding box). Leave all blank for nationwide.</label></div>
  <div class="col-md-3"><input name="min_lat" class="form-control" placeholder="min latitude"></div>
  <div class="col-md-3"><input name="max_lat" class="form-control" placeholder="max latitude"></div>
  <div class="col-md-3"><input name="min_lng" class="form-control" placeholder="min longitude"></div>
  <div class="col-md-3"><input name="max_lng" class="form-control" placeholder="max longitude"></div>
  <div class="col-12"><button class="btn btn-primary">Create account</button></div>
</form>
"""

_CREATED = """
<h3>Account created</h3>
<div class="alert alert-warning">Copy this temporary password now. It is shown <strong>once</strong>. Send it to the person through a secure channel (not a group chat).</div>
<p>Email: <strong>{{ email }}</strong><br>Temporary password: <code style="font-size:1.2rem">{{ password }}</code></p>
<p class="small text-muted">At first sign-in they must set a new password and turn on two-step login.</p>
<a class="btn btn-primary" href="{{ url_for('agency_list') }}">Back to agency accounts</a>
"""

_AUDIT = """
<h3>Audit log</h3>
{% if broken is none %}<div class="alert alert-success">Chain check: intact ({{ total }} entries). No entry has been altered or removed.</div>
{% else %}<div class="alert alert-danger"><strong>Chain broken at entry #{{ broken }}.</strong> Records may have been edited or deleted.</div>{% endif %}
<div class="table-responsive"><table class="table table-sm bg-white small">
<tr><th>#</th><th>Time (UTC)</th><th>Who</th><th>Action</th><th>Target</th><th>IP</th></tr>
{% for r in rows %}<tr><td>{{ r.id }}</td><td>{{ r.created_at }}</td><td>{{ r.actor_email or '-' }}</td><td>{{ r.action }}</td><td>{{ r.target }}</td><td>{{ r.ip }}</td></tr>{% endfor %}
</table></div><p class="text-muted small">Showing the latest 200.</p>
"""


# --------------------------------------------------------------------------- #
# 3. THE PLUG-IN
# --------------------------------------------------------------------------- #
def init_agency_module(app, db, User, Incident, SafetySession, login_required, current_user):

    # ---- database tables ----
    class AgencyProfile(db.Model):
        """Extra details for responder/admin users."""
        __tablename__ = "agency_profile"
        id = db.Column(db.Integer, primary_key=True)
        user_id = db.Column(db.Integer, db.ForeignKey("user.id"), unique=True, nullable=False)
        agency_name = db.Column(db.String(120), nullable=False, default="Unassigned")
        unit = db.Column(db.String(120))
        phone = db.Column(db.String(30))
        authority_ref = db.Column(db.String(120))                # reference of the written approval letter
        min_lat = db.Column(db.Float); max_lat = db.Column(db.Float)
        min_lng = db.Column(db.Float); max_lng = db.Column(db.Float)
        is_active = db.Column(db.Boolean, default=True, nullable=False)
        must_change_password = db.Column(db.Boolean, default=False, nullable=False)
        mfa_enabled = db.Column(db.Boolean, default=False, nullable=False)
        totp_secret_enc = db.Column(db.LargeBinary)              # the MFA secret, encrypted
        last_totp_step = db.Column(db.Integer, default=0, nullable=False)   # blocks code re-use
        created_by = db.Column(db.Integer, db.ForeignKey("user.id"))
        created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
        deactivated_at = db.Column(db.DateTime)

    class AuditLog(db.Model):
        """Append-only, hash-chained record of sensitive actions."""
        __tablename__ = "audit_log"
        id = db.Column(db.Integer, primary_key=True)
        created_at = db.Column(db.DateTime, nullable=False)
        actor_id = db.Column(db.Integer)
        actor_email = db.Column(db.String(120))
        action = db.Column(db.String(60), nullable=False)
        target = db.Column(db.String(200))
        ip = db.Column(db.String(64))
        prev_hash = db.Column(db.String(64), nullable=False)
        entry_hash = db.Column(db.String(64), nullable=False)

    # ---- helpers that touch the database ----
    def profile_for(user):
        """Get the user's profile, creating a blank one for older demo/bootstrap accounts."""
        profile = AgencyProfile.query.filter_by(user_id=user.id).first()
        if not profile:
            profile = AgencyProfile(user_id=user.id)
            db.session.add(profile)
            db.session.commit()
        return profile

    def audit(action, target="", actor=None):
        """Append one entry to the hash chain. Never lets a logging problem break a page."""
        try:
            who = actor or current_user()
            last = AuditLog.query.order_by(AuditLog.id.desc()).first()
            prev = last.entry_hash if last else GENESIS
            now = datetime.utcnow().replace(microsecond=0)
            target, ip = (target or "")[:200], client_ip()[:64]
            actor_id = who.id if who else None
            db.session.add(AuditLog(
                created_at=now, actor_id=actor_id, actor_email=who.email if who else "",
                action=action, target=target, ip=ip, prev_hash=prev,
                entry_hash=chain_hash(prev, audit_payload(now, actor_id, action, target, ip))))
            db.session.commit()
        except Exception:
            db.session.rollback()

    def admin_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user or user.role != "admin":
                flash("Administrator access is required.", "danger")
                return redirect(url_for("index"))
            return view(*args, **kwargs)
        return wrapped

    def page(title, body, **context):
        return render_template_string(_HEAD + body + _FOOT, title=title, user=current_user(), **context)

    # ---- least privilege: what may this person see? ----
    def box_for(user):
        if not user or user.role == "admin":
            return None                                          # admins see everything
        profile = AgencyProfile.query.filter_by(user_id=user.id).first()
        return (profile.min_lat, profile.max_lat, profile.min_lng, profile.max_lng) if profile else None

    def visible_incidents(user):
        """A query of the incidents this user is allowed to see."""
        query = Incident.query
        box = box_for(user)
        if box:
            min_lat, max_lat, min_lng, max_lng = box
            if min_lat is not None: query = query.filter(Incident.latitude >= min_lat)
            if max_lat is not None: query = query.filter(Incident.latitude <= max_lat)
            if min_lng is not None: query = query.filter(Incident.longitude >= min_lng)
            if max_lng is not None: query = query.filter(Incident.longitude <= max_lng)
        return query

    def can_view(user, incident):
        return in_box(incident.latitude, incident.longitude, box_for(user))

    def allows_point(user, lat, lng):
        return in_box(lat, lng, box_for(user))

    # ---- the gate: runs before every request ----
    allowed_prefixes = ("/static", "/health", "/logout", "/mfa/", "/account/password")

    @app.before_request
    def agency_gate():
        user = current_user()
        if not user or user.role not in AGENCY_ROLES:
            return None
        profile = profile_for(user)
        if not profile.is_active:                                # deactivated while signed in
            session.clear()
            flash("This account has been deactivated.", "danger")
            return redirect(url_for("login"))
        if request.path.startswith(allowed_prefixes):
            return None
        if profile.must_change_password:
            return redirect(url_for("account_password"))
        if REQUIRE_MFA or profile.mfa_enabled:
            if not profile.mfa_enabled:
                return redirect(url_for("mfa_setup"))
            if not session.get("mfa_ok"):
                return redirect(url_for("mfa_verify"))
        return None

    # ---- MFA routes ----
    @app.route("/mfa/setup", methods=["GET", "POST"])
    @login_required
    def mfa_setup():
        user = current_user()
        if user.role not in AGENCY_ROLES:
            return redirect(url_for("dashboard"))
        profile = profile_for(user)
        if profile.mfa_enabled:
            return redirect(url_for("dashboard"))
        secret = session.get("mfa_pending") or new_totp_secret()
        session["mfa_pending"] = secret
        if request.method == "POST":
            step = verify_totp(secret, request.form.get("code"))
            if step:
                profile.totp_secret_enc = encrypt_bytes(secret.encode())
                profile.mfa_enabled, profile.last_totp_step = True, step
                db.session.commit()
                session.pop("mfa_pending", None)
                session["mfa_ok"] = True
                audit("mfa_enabled")
                flash("Two-step login is now on.", "success")
                return redirect(url_for("dashboard"))
            flash("That code was not correct. Check the key and your phone's clock.", "danger")
        return page("Two-step login", _MFA_SETUP, secret=secret, email=user.email, uri=otpauth_uri(secret, user.email),
                    server_time=datetime.utcnow().strftime("%H:%M:%S"))

    @app.route("/mfa/verify", methods=["GET", "POST"])
    @login_required
    def mfa_verify():
        user = current_user()
        profile = profile_for(user)
        if not profile.mfa_enabled:
            return redirect(url_for("mfa_setup"))
        if request.method == "POST":
            secret = decrypt_bytes(profile.totp_secret_enc).decode()
            step = verify_totp(secret, request.form.get("code"), profile.last_totp_step)
            if step:
                profile.last_totp_step = step
                db.session.commit()
                session["mfa_ok"] = True
                audit("mfa_success")
                return redirect(url_for("dashboard"))
            audit("mfa_fail")
            flash("Incorrect or already-used code.", "danger")
        return page("Verify", _MFA_VERIFY)

    # ---- password change (also used for the forced first change) ----
    @app.route("/account/password", methods=["GET", "POST"])
    @login_required
    def account_password():
        user = current_user()
        profile = profile_for(user) if user.role in AGENCY_ROLES else None
        if request.method == "POST":
            current, new, confirm = (request.form.get(k, "") for k in ("current", "new", "confirm"))
            if not check_password_hash(user.password_hash, current):
                flash("Your current password is not correct.", "danger")
            elif len(new) < 12:
                flash("Use at least 12 characters.", "danger")
            elif new == current:
                flash("Choose a password different from the old one.", "danger")
            elif new != confirm:
                flash("The new passwords do not match.", "danger")
            else:
                user.password_hash = generate_password_hash(new)
                if profile:
                    profile.must_change_password = False
                db.session.commit()
                audit("password_changed")
                flash("Password updated.", "success")
                return redirect(url_for("dashboard"))
        return page("Change password", _PASSWORD, forced=bool(profile and profile.must_change_password))

    # ---- admin: agency accounts ----
    @app.route("/admin/agencies")
    @admin_required
    def agency_list():
        rows = (db.session.query(AgencyProfile, User).join(User, User.id == AgencyProfile.user_id)
                .order_by(AgencyProfile.created_at.desc()).all())
        return page("Agency accounts", _AGENCIES, rows=rows, agencies=AGENCY_CHOICES, me=current_user())

    @app.route("/admin/agencies/create", methods=["POST"])
    @admin_required
    def agency_create():
        form = request.form
        name, email = form.get("full_name", "").strip(), form.get("email", "").strip().lower()
        if not name or "@" not in email or not form.get("authority_ref", "").strip():
            flash("Name, a valid email and the authority letter reference are required.", "danger")
            return redirect(url_for("agency_list"))
        if User.query.filter_by(email=email).first():
            flash("That email is already registered.", "danger")
            return redirect(url_for("agency_list"))
        try:
            bounds = [float(form[k]) if form.get(k, "").strip() else None for k in ("min_lat", "max_lat", "min_lng", "max_lng")]
            if (bounds[0] is not None and bounds[1] is not None and bounds[0] > bounds[1]) or \
               (bounds[2] is not None and bounds[3] is not None and bounds[2] > bounds[3]):
                raise ValueError
        except ValueError:
            flash("Region values must be numbers, with minimum smaller than maximum.", "danger")
            return redirect(url_for("agency_list"))
        temp_password = secrets.token_urlsafe(12)
        user = User(full_name=name, email=email, role="responder", password_hash=generate_password_hash(temp_password))
        db.session.add(user)
        db.session.flush()                                        # gives `user` an id
        phone = normalize_ng_phone(form.get("phone", ""))
        db.session.add(AgencyProfile(
            user_id=user.id, agency_name=form.get("agency_name", "Other"), unit=form.get("unit", "").strip(),
            phone=phone, authority_ref=form.get("authority_ref", "").strip(),
            min_lat=bounds[0], max_lat=bounds[1], min_lng=bounds[2], max_lng=bounds[3],
            must_change_password=True, created_by=current_user().id))
        db.session.commit()
        audit("agency_account_created", f"{email} ({form.get('agency_name', '')})")
        return page("Account created", _CREATED, email=email, password=temp_password)

    @app.route("/admin/agencies/<int:profile_id>/toggle", methods=["POST"])
    @admin_required
    def agency_toggle(profile_id):
        profile = db.session.get(AgencyProfile, profile_id)
        if profile and profile.user_id != current_user().id:
            profile.is_active = not profile.is_active
            profile.deactivated_at = None if profile.is_active else datetime.utcnow()
            db.session.commit()
            audit("agency_reactivated" if profile.is_active else "agency_deactivated", f"user {profile.user_id}")
        return redirect(url_for("agency_list"))

    @app.route("/admin/agencies/<int:profile_id>/reset-mfa", methods=["POST"])
    @admin_required
    def agency_reset_mfa(profile_id):
        profile = db.session.get(AgencyProfile, profile_id)
        if profile and profile.user_id != current_user().id:
            profile.mfa_enabled, profile.totp_secret_enc, profile.last_totp_step = False, None, 0
            db.session.commit()
            audit("mfa_reset", f"user {profile.user_id}")
        return redirect(url_for("agency_list"))

    @app.route("/admin/audit")
    @admin_required
    def audit_view():
        everything = AuditLog.query.order_by(AuditLog.id.asc()).all()
        broken = first_broken_entry([(r.id, r.prev_hash, r.entry_hash,
                                      audit_payload(r.created_at, r.actor_id, r.action, r.target or "", r.ip or ""))
                                     for r in everything])
        return page("Audit log", _AUDIT, rows=list(reversed(everything))[:200], broken=broken, total=len(everything))

    # ---- automatic audit logging of sensitive routes ----
    audited = {
        ("responder", "GET"): "view_case_list", ("admin_assistant", "GET"): "view_case_brief",
        ("evidence", "GET"): "view_evidence", ("update_status", "POST"): "update_case_status",
        ("commander_map", "GET"): "view_live_map", ("face.face_identify", "POST"): "face_search",
        ("face.face_enroll", "POST"): "face_enrol", ("face.face_delete", "POST"): "face_delete",
        ("sos", "POST"): "sos_triggered",
        ("face.face_live", "GET"): "face_live_opened", ("face.face_log", "GET"): "face_log_viewed",
        ("face.face_log_csv", "GET"): "face_log_exported",
    }

    @app.after_request
    def audit_hook(response):
        key = (request.endpoint, request.method)
        if key in audited and response.status_code < 400:
            audit(audited[key], request.path)
        elif key == ("login", "POST"):
            email = request.form.get("email", "").strip().lower()
            if response.status_code in (301, 302, 303):
                audit("login_success", email)
            elif response.status_code == 200:                     # form shown again = wrong password
                audit("login_fail", email, actor=None)
        return response

    # ---- minimal secure SMS alerts ----
    @app.after_request
    def alert_hook(response):
        if request.method != "POST" or request.endpoint not in {"sos", "report"} or response.status_code not in (301, 302, 303):
            return response
        try:
            user = current_user()
            incident = Incident.query.filter_by(reporter_id=user.id).order_by(Incident.id.desc()).first() if user else None
            if not incident or (datetime.utcnow() - incident.created_at).total_seconds() > 15:
                return response                                    # nothing new was created
            if incident.incident_type not in HIGH_PRIORITY:
                return response
            phones = []
            for profile in AgencyProfile.query.filter_by(is_active=True).all():
                if profile.phone and in_box(incident.latitude, incident.longitude,
                                            (profile.min_lat, profile.max_lat, profile.min_lng, profile.max_lng)):
                    phones.append(profile.phone)
            threading.Thread(target=send_many, args=(phones, responder_alert_text(incident.id)), daemon=True).start()
            trusted = normalize_ng_phone(user.trusted_contact or "")
            if incident.incident_type == "Emergency SOS" and trusted:
                threading.Thread(target=send_many, args=([trusted], trusted_contact_text(user.full_name)), daemon=True).start()
            audit("alert_dispatched", f"case {incident.id}, {len(phones)} responder(s)")
        except Exception:
            db.session.rollback()
        return response

    return SimpleNamespace(incidents=visible_incidents, can_view=can_view, allows_point=allows_point,
                           AgencyProfile=AgencyProfile, AuditLog=AuditLog, audit=audit, profile_for=profile_for)
