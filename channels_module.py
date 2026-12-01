"""
channels_module.py  -  Secure channels (team chat) for GuardianLink NG
======================================================================

Plugs into app.py:
    init_channels(app, db, User, Incident, scope, current_user, login_required)

WHAT IT GIVES YOU (explained in docs/06_SECURE_CHANNELS_EXPLAINED.md)
  * Private channels: general, by region, by agency, or attached to one case
  * Only members can read or post; only admins create channels or manage members
  * Everyone is already protected by your login + MFA gate + deactivation
  * Messages are stored ENCRYPTED in the database
  * Optional auto-delete (messages older than N hours are erased)
  * Audit log entries for who created / joined / left / sent (never the text itself)

HONEST LIMIT
  Messages are encrypted at rest, but the SERVER can read them while processing
  (this is not end-to-end encryption). Use Signal or a self-hosted Matrix server
  for the most sensitive conversations.
"""

from datetime import datetime, timedelta
from functools import wraps
from types import SimpleNamespace

from flask import flash, jsonify, redirect, render_template_string, request, url_for

from agency_module import AGENCY_ROLES
from face_module import _FOOT, _HEAD
from security_module import allow, decrypt_bytes, encrypt_bytes

KINDS = ["general", "region", "agency", "case"]
MAX_MESSAGE_CHARS = 2000
MESSAGES_PER_MINUTE = 30


# --------------------------------------------------------------------------- #
# 1. PURE FUNCTIONS (tested on their own)
# --------------------------------------------------------------------------- #
def clean_message(text):
    """Trim a message; return (text, error). Empty or too-long messages are refused."""
    text = (text or "").strip()
    if not text:
        return None, "Type a message first."
    if len(text) > MAX_MESSAGE_CHARS:
        return None, f"Messages can be at most {MAX_MESSAGE_CHARS} characters."
    return text, None


def clean_channel_name(name):
    name = " ".join((name or "").split())
    if not 3 <= len(name) <= 80:
        return None, "Channel names need 3 to 80 characters."
    return name, None


def parse_expiry_hours(raw):
    """Blank = keep forever. Otherwise 1 to 720 hours (30 days). Returns (hours, error)."""
    raw = (raw or "").strip()
    if not raw:
        return None, None
    if not raw.isdigit() or not 1 <= int(raw) <= 720:
        return None, "Auto-delete must be a whole number of hours from 1 to 720."
    return int(raw), None


def format_time(moment):
    return moment.strftime("%d %b %H:%M UTC")


# --------------------------------------------------------------------------- #
# 2. PAGE TEMPLATES
# --------------------------------------------------------------------------- #
_LIST = """
<h3>Secure channels</h3>
<p class="text-muted small">Private team chat for verified agency users. Messages are stored encrypted. The server can still read them, so use Signal or Matrix for the most sensitive talks.</p>
<div class="table-responsive"><table class="table table-sm bg-white align-middle">
<tr><th>Channel</th><th>Type</th><th>Members</th><th>Auto-delete</th><th></th></tr>
{% for c, count, is_member in rows %}
<tr><td>{{ c.name }}{% if c.incident_id %}<br><span class="small text-muted">Case #{{ c.incident_id }}</span>{% endif %}</td>
<td>{{ c.kind }}</td><td>{{ count }}</td><td>{{ (c.expire_hours ~ ' h') if c.expire_hours else 'Never' }}</td>
<td>{% if is_member %}<a class="btn btn-sm btn-primary" href="{{ url_for('channel_view', channel_id=c.id) }}">Open</a>
{% elif me.role == 'admin' %}<form class="d-inline" method="post" action="{{ url_for('channel_join', channel_id=c.id) }}"><button class="btn btn-sm btn-outline-secondary">Join (logged)</button></form>{% endif %}</td></tr>
{% else %}<tr><td colspan="5" class="text-muted">You are not in any channel yet.</td></tr>{% endfor %}
</table></div>
{% if me.role == 'admin' %}
<h5 class="mt-4">Create a channel</h5>
<form method="post" action="{{ url_for('channel_create') }}" class="row g-2 bg-white p-3 border rounded">
  <div class="col-md-6"><label class="form-label">Name</label><input name="name" class="form-control" required></div>
  <div class="col-md-3"><label class="form-label">Type</label><select name="kind" class="form-select">{% for k in kinds %}<option>{{ k }}</option>{% endfor %}</select></div>
  <div class="col-md-3"><label class="form-label">Case number (case type)</label><input name="incident_id" class="form-control" inputmode="numeric"></div>
  <div class="col-md-6"><label class="form-label">Auto-delete messages after (hours, optional)</label><input name="expire_hours" class="form-control" inputmode="numeric" placeholder="e.g. 72"></div>
  <div class="col-12"><button class="btn btn-primary">Create channel</button></div>
</form>{% endif %}
"""

_CHANNEL = """
<div class="d-flex justify-content-between align-items-center">
  <h3 class="mb-0">{{ channel.name }}</h3><a href="{{ url_for('channel_list') }}">&larr; All channels</a>
</div>
<p class="text-muted small mb-2">{{ channel.kind }}{% if channel.incident_id %} &middot; Case #{{ channel.incident_id }}{% endif %}
 {% if channel.expire_hours %}&middot; messages auto-delete after {{ channel.expire_hours }} h{% endif %}
 {% if channel.is_archived %}&middot; <strong>archived (read-only)</strong>{% endif %}</p>
<div id="log" class="bg-white border rounded p-3 mb-2" style="height:340px;overflow-y:auto"></div>
{% if not channel.is_archived %}
<form id="send" class="d-flex gap-2 mb-3">
  <input id="msg" class="form-control" maxlength="2000" autocomplete="off" placeholder="Type a message" required>
  <button class="btn btn-primary">Send</button>
</form>{% endif %}
<h6>Members ({{ members|length }})</h6>
<ul class="list-group mb-3">
{% for u in members %}<li class="list-group-item d-flex justify-content-between align-items-center">
  <span>{{ u.full_name }} <span class="small text-muted">{{ u.email }} &middot; {{ u.role }}</span></span>
  {% if me.role == 'admin' %}<form method="post" action="{{ url_for('channel_remove_member', channel_id=channel.id, user_id=u.id) }}"><button class="btn btn-sm btn-outline-danger">Remove</button></form>{% endif %}
</li>{% endfor %}</ul>
{% if me.role == 'admin' %}
<form method="post" action="{{ url_for('channel_add_member', channel_id=channel.id) }}" class="d-flex gap-2 mb-2">
  <select name="user_id" class="form-select">{% for u in candidates %}<option value="{{ u.id }}">{{ u.full_name }} ({{ u.email }})</option>{% endfor %}</select>
  <button class="btn btn-outline-primary">Add member</button>
</form>
{% if not channel.is_archived %}<form method="post" action="{{ url_for('channel_archive', channel_id=channel.id) }}" onsubmit="return confirm('Archive this channel? It becomes read-only.');"><button class="btn btn-sm btn-outline-danger">Archive channel</button></form>{% endif %}
{% endif %}
<script>
const CH = {{ channel.id }};
let last = 0;
const log = document.getElementById('log');

// Build each message with textContent (never innerHTML) so nobody can inject script into the chat.
function addMessage(m) {
  const box = document.createElement('div'); box.className = 'mb-2';
  const head = document.createElement('div'); head.className = 'small text-muted';
  head.textContent = m.sender + ' (' + m.role + ') \\u00b7 ' + m.time;
  const body = document.createElement('div'); body.style.whiteSpace = 'pre-wrap'; body.textContent = m.body;
  box.append(head, body); log.appendChild(box); last = Math.max(last, m.id);
}

// Ask the server for messages newer than the last one we have.
async function poll() {
  const r = await fetch('/channels/' + CH + '/messages?after=' + last);
  if (!r.ok) return;
  const data = await r.json();
  data.messages.forEach(addMessage);
  if (data.messages.length) log.scrollTop = log.scrollHeight;
}

const form = document.getElementById('send');
if (form) form.onsubmit = async event => {
  event.preventDefault();
  const input = document.getElementById('msg');
  const text = input.value.trim();
  if (!text) return;
  input.value = '';
  const r = await fetch('/channels/' + CH + '/send', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ body: text })
  });
  if (!r.ok) { const d = await r.json(); alert(d.message || 'Message not sent'); }
  poll();
};
poll();
setInterval(poll, 4000);   // check for new messages every 4 seconds
</script>
"""


# --------------------------------------------------------------------------- #
# 3. THE PLUG-IN
# --------------------------------------------------------------------------- #
def init_channels(app, db, User, Incident, scope, current_user, login_required):
    audit = scope.audit

    # ---- tables ----
    class Channel(db.Model):
        __tablename__ = "channel"
        id = db.Column(db.Integer, primary_key=True)
        name = db.Column(db.String(80), nullable=False)
        kind = db.Column(db.String(20), nullable=False, default="general")
        incident_id = db.Column(db.Integer, db.ForeignKey("incident.id"))
        expire_hours = db.Column(db.Integer)                     # None = keep forever
        is_archived = db.Column(db.Boolean, default=False, nullable=False)
        created_by = db.Column(db.Integer, db.ForeignKey("user.id"))
        created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    class ChannelMember(db.Model):
        __tablename__ = "channel_member"
        id = db.Column(db.Integer, primary_key=True)
        channel_id = db.Column(db.Integer, db.ForeignKey("channel.id"), nullable=False, index=True)
        user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
        added_by = db.Column(db.Integer, db.ForeignKey("user.id"))
        added_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
        __table_args__ = (db.UniqueConstraint("channel_id", "user_id", name="one_membership"),)

    class ChannelMessage(db.Model):
        __tablename__ = "channel_message"
        id = db.Column(db.Integer, primary_key=True)
        channel_id = db.Column(db.Integer, db.ForeignKey("channel.id"), nullable=False, index=True)
        sender_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
        body_enc = db.Column(db.LargeBinary, nullable=False)     # the message, encrypted
        created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    # ---- helpers ----
    def agency_only(view):
        """Signed in AND a responder/admin (citizens never reach channels)."""
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user().role not in AGENCY_ROLES:
                flash("Secure channels are for verified agency users.", "danger")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)
        return wrapped

    def admin_only(view):
        @wraps(view)
        @agency_only
        def wrapped(*args, **kwargs):
            if current_user().role != "admin":
                flash("Administrator access is required.", "danger")
                return redirect(url_for("channel_list"))
            return view(*args, **kwargs)
        return wrapped

    def page(title, body, **context):
        return render_template_string(_HEAD + body + _FOOT, title=title, user=current_user(), me=current_user(), **context)

    def is_member(channel_id, user_id):
        return ChannelMember.query.filter_by(channel_id=channel_id, user_id=user_id).first() is not None

    def purge_expired(channel):
        """Erase messages older than the channel's auto-delete time."""
        if channel.expire_hours:
            cutoff = datetime.utcnow() - timedelta(hours=channel.expire_hours)
            ChannelMessage.query.filter(ChannelMessage.channel_id == channel.id,
                                        ChannelMessage.created_at < cutoff).delete()
            db.session.commit()

    def active_agency_users():
        inactive = {p.user_id for p in scope.AgencyProfile.query.filter_by(is_active=False).all()}
        users = User.query.filter(User.role.in_(list(AGENCY_ROLES))).order_by(User.full_name).all()
        return [u for u in users if u.id not in inactive]

    def member_users(channel_id):
        ids = [m.user_id for m in ChannelMember.query.filter_by(channel_id=channel_id).all()]
        return User.query.filter(User.id.in_(ids)).order_by(User.full_name).all() if ids else []

    def open_channel_or_none(channel_id):
        """The channel, but only if the signed-in user is a member."""
        channel = db.session.get(Channel, channel_id)
        return channel if channel and is_member(channel.id, current_user().id) else None

    # ---- list + create ----
    @app.route("/channels")
    @agency_only
    def channel_list():
        user = current_user()
        query = Channel.query.filter_by(is_archived=False).order_by(Channel.created_at.desc())
        rows = []
        for channel in query.all():
            member = is_member(channel.id, user.id)
            if member or user.role == "admin":                   # others never see the channel exists
                count = ChannelMember.query.filter_by(channel_id=channel.id).count()
                rows.append((channel, count, member))
        return page("Secure channels", _LIST, rows=rows, kinds=KINDS)

    @app.route("/channels/create", methods=["POST"])
    @admin_only
    def channel_create():
        name, error = clean_channel_name(request.form.get("name"))
        hours, error2 = parse_expiry_hours(request.form.get("expire_hours"))
        kind = request.form.get("kind", "general")
        incident_id = None
        if kind not in KINDS:
            error = "Unknown channel type."
        if kind == "case":
            raw = (request.form.get("incident_id") or "").strip()
            if not raw.isdigit() or not db.session.get(Incident, int(raw)):
                error = "Enter an existing case number for a case channel."
            else:
                incident_id = int(raw)
        if error or error2:
            flash(error or error2, "danger")
            return redirect(url_for("channel_list"))
        channel = Channel(name=name, kind=kind, incident_id=incident_id, expire_hours=hours, created_by=current_user().id)
        db.session.add(channel)
        db.session.flush()
        db.session.add(ChannelMember(channel_id=channel.id, user_id=current_user().id, added_by=current_user().id))
        db.session.commit()
        audit("channel_created", f"{channel.id} {name} ({kind})")
        return redirect(url_for("channel_view", channel_id=channel.id))

    # ---- one channel ----
    @app.route("/channels/<int:channel_id>")
    @agency_only
    def channel_view(channel_id):
        channel = open_channel_or_none(channel_id)
        if not channel:
            flash("Channel not found, or you are not a member.", "danger")
            return redirect(url_for("channel_list"))
        members = member_users(channel.id)
        member_ids = {u.id for u in members}
        candidates = [u for u in active_agency_users() if u.id not in member_ids]
        audit("channel_opened", str(channel.id))
        return page(channel.name, _CHANNEL, channel=channel, members=members, candidates=candidates)

    @app.route("/channels/<int:channel_id>/messages")
    @agency_only
    def channel_messages(channel_id):
        channel = open_channel_or_none(channel_id)
        if not channel:
            return jsonify(ok=False, message="Not a member."), 403
        purge_expired(channel)
        after = request.args.get("after", "0")
        after = int(after) if after.isdigit() else 0
        query = ChannelMessage.query.filter_by(channel_id=channel.id)
        if after == 0:                                            # first load: the latest 100
            found = list(reversed(query.order_by(ChannelMessage.id.desc()).limit(100).all()))
        else:
            found = query.filter(ChannelMessage.id > after).order_by(ChannelMessage.id.asc()).limit(100).all()
        senders = {u.id: u for u in User.query.filter(User.id.in_(list({m.sender_id for m in found}))).all()} if found else {}
        return jsonify(ok=True, messages=[{
            "id": m.id, "sender": senders[m.sender_id].full_name, "role": senders[m.sender_id].role,
            "time": format_time(m.created_at), "body": decrypt_bytes(m.body_enc).decode("utf-8"),
        } for m in found])

    @app.route("/channels/<int:channel_id>/send", methods=["POST"])
    @agency_only
    def channel_send(channel_id):
        channel = open_channel_or_none(channel_id)
        if not channel:
            return jsonify(ok=False, message="Not a member."), 403
        if channel.is_archived:
            return jsonify(ok=False, message="This channel is archived (read-only)."), 400
        if not allow(f"channel-send|{current_user().id}", MESSAGES_PER_MINUTE, 60):
            return jsonify(ok=False, message="You are sending too fast. Wait a moment."), 429
        text, error = clean_message((request.get_json(silent=True) or {}).get("body"))
        if error:
            return jsonify(ok=False, message=error), 400
        purge_expired(channel)
        db.session.add(ChannelMessage(channel_id=channel.id, sender_id=current_user().id,
                                      body_enc=encrypt_bytes(text.encode("utf-8"))))
        db.session.commit()
        audit("channel_message", f"channel {channel.id}")         # who and where, never the words
        return jsonify(ok=True)

    # ---- admin: members and archive ----
    @app.route("/channels/<int:channel_id>/join", methods=["POST"])
    @admin_only
    def channel_join(channel_id):
        channel = db.session.get(Channel, channel_id)
        if channel and not is_member(channel.id, current_user().id):
            db.session.add(ChannelMember(channel_id=channel.id, user_id=current_user().id, added_by=current_user().id))
            db.session.commit()
            audit("channel_admin_joined", f"channel {channel.id}")
            return redirect(url_for("channel_view", channel_id=channel.id))
        return redirect(url_for("channel_list"))

    @app.route("/channels/<int:channel_id>/members/add", methods=["POST"])
    @admin_only
    def channel_add_member(channel_id):
        channel = open_channel_or_none(channel_id)
        raw = request.form.get("user_id", "")
        target = db.session.get(User, int(raw)) if raw.isdigit() else None
        if channel and target and target.id in {u.id for u in active_agency_users()} and not is_member(channel.id, target.id):
            incident = db.session.get(Incident, channel.incident_id) if channel.incident_id else None
            if incident and not scope.can_view(target, incident):
                flash("That person's region does not cover this case, so they cannot be added.", "danger")
            else:
                db.session.add(ChannelMember(channel_id=channel.id, user_id=target.id, added_by=current_user().id))
                db.session.commit()
                audit("channel_member_added", f"channel {channel.id} user {target.id}")
        return redirect(url_for("channel_view", channel_id=channel_id))

    @app.route("/channels/<int:channel_id>/members/<int:user_id>/remove", methods=["POST"])
    @admin_only
    def channel_remove_member(channel_id, user_id):
        channel = open_channel_or_none(channel_id)
        if channel:
            ChannelMember.query.filter_by(channel_id=channel.id, user_id=user_id).delete()
            db.session.commit()
            audit("channel_member_removed", f"channel {channel.id} user {user_id}")
            if user_id == current_user().id:
                return redirect(url_for("channel_list"))
        return redirect(url_for("channel_view", channel_id=channel_id))

    @app.route("/channels/<int:channel_id>/archive", methods=["POST"])
    @admin_only
    def channel_archive(channel_id):
        channel = open_channel_or_none(channel_id)
        if channel:
            channel.is_archived = True
            db.session.commit()
            audit("channel_archived", f"channel {channel.id}")
        return redirect(url_for("channel_list"))

    return SimpleNamespace(Channel=Channel, ChannelMember=ChannelMember, ChannelMessage=ChannelMessage)
