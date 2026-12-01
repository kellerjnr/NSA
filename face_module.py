"""
face_module.py  -  Face registration + identification add-on for GuardianLink NG
================================================================================

WHAT THIS FILE DOES
  1. ENROL    : a signed-in user gives consent, looks at the camera (or uploads a
                photo) and the app stores a small, cropped, grey-scale picture of
                their face in the database.
  2. IDENTIFY : a responder/admin captures a face. The app compares it with every
                enrolled face and answers "closest enrolled person + how close",
                or "no match".
  3. DELETE   : a user can remove their own face data at any time.
  4. AUDIT    : every enrol / delete / identify action is written to a log table.

HOW IT PLUGS INTO app.py  (only two lines are added there)
      from face_module import init_face_module
      init_face_module(app, db, User, login_required, responder_required, current_user)

HOW THE RECOGNITION WORKS (plain English)
  * Detection : OpenCV's Haar cascade finds where the face is in the picture.
  * Recognition: OpenCV's LBPH (Local Binary Patterns Histograms) recogniser turns
                each face into a texture "fingerprint" and measures the distance
                between two fingerprints. SMALLER distance = MORE similar.
  * We accept a match only if the distance is below MATCH_THRESHOLD.

IMPORTANT LIMITS (say these in your project defence)
  * LBPH is a classic, lightweight method. It is NOT as accurate as modern deep
    learning models and is sensitive to lighting and head angle.
  * A match is decision-support, never proof of identity.
  * Face data is biometric = sensitive personal data under the Nigeria Data
    Protection Act 2023. This module is therefore opt-in, consent-recorded,
    deletable, restricted to responders/admins for identification, and audited.
"""

import base64
import csv
import io
import os
import re
from datetime import datetime
from functools import wraps

import cv2
import numpy as np
from flask import Blueprint, Response, flash, jsonify, redirect, render_template_string, request, url_for

from markupsafe import escape

from security_module import decrypt_bytes, encrypt_bytes   # face pictures are stored ENCRYPTED


# --------------------------------------------------------------------------- #
# 1. SETTINGS  (tune these; they are explained in FACE_RECOGNITION_EXPLAINED.md)
# --------------------------------------------------------------------------- #
FACE_SIZE = (200, 200)          # every stored face is resized to 200x200 pixels
MIN_FACE_PIXELS = 80            # reject faces smaller than 80px wide (too far away)
MIN_SHARPNESS = 30.0            # reject blurry pictures (Laplacian variance)
MAX_SAMPLES_PER_USER = 5        # a user may store at most 5 face pictures
# LBPH distance: lower = more similar. ~50 is strict, ~80 is loose. Override with
# an environment variable so you can tune without editing code.
MATCH_THRESHOLD = float(os.environ.get("FACE_MATCH_THRESHOLD", "70"))


# --------------------------------------------------------------------------- #
# 2. PURE IMAGE FUNCTIONS (no database, no Flask - easy to test on their own)
# --------------------------------------------------------------------------- #
_detector = None  # the Haar cascade is loaded once, the first time it is needed


def get_detector():
    """Load OpenCV's built-in frontal-face detector (cached after first call)."""
    global _detector
    if _detector is None:
        path = os.path.join(cv2.data.haarcascades, "haarcascade_frontalface_default.xml")
        detector = cv2.CascadeClassifier(path)
        if detector.empty():
            # Happens if the wrong OpenCV build is installed. See requirements.txt.
            raise RuntimeError(
                "Face detector file not found. Install opencv-contrib-python-headless==4.10.0.84"
            )
        _detector = detector
    return _detector


def decode_image(data):
    """
    Turn what the browser sent into an OpenCV image.
    `data` is either a data-URL string ("data:image/jpeg;base64,....") coming from
    the webcam canvas, or raw bytes from a file upload.
    Returns a BGR numpy array, or None if the data is not a readable image.
    """
    try:
        if isinstance(data, str):
            if "," in data:                       # strip the "data:image/jpeg;base64," prefix
                data = data.split(",", 1)[1]
            data = base64.b64decode(data)
        array = np.frombuffer(data, dtype=np.uint8)
        return cv2.imdecode(array, cv2.IMREAD_COLOR)   # None if it is not an image
    except Exception:
        return None


def extract_face(image, require_single=False):
    """
    Find the face in `image` and return (face_crop, error_message).

    face_crop is a 200x200 grey-scale, contrast-normalised picture, or None.
    If require_single is True (used when ENROLLING) we refuse pictures that contain
    more than one face so we never store somebody else's face under your name.
    When identifying, we use the largest face.
    """
    if image is None:
        return None, "That file could not be read as an image."

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    faces = get_detector().detectMultiScale(
        gray, scaleFactor=1.1, minNeighbors=5, minSize=(MIN_FACE_PIXELS, MIN_FACE_PIXELS)
    )

    if len(faces) == 0:
        return None, "No face found. Face the camera in good light, closer to the lens."
    if require_single and len(faces) > 1:
        return None, "More than one face found. Only the person enrolling should be in the picture."

    x, y, w, h = max(faces, key=lambda box: box[2] * box[3])   # biggest face
    crop = gray[y:y + h, x:x + w]

    # Blur check: the variance of the Laplacian is low for blurry pictures.
    if cv2.Laplacian(crop, cv2.CV_64F).var() < MIN_SHARPNESS:
        return None, "The picture is too blurry. Hold still and try again."

    crop = cv2.resize(crop, FACE_SIZE)
    crop = cv2.equalizeHist(crop)      # evens out lighting differences
    return crop, None


def encode_face(face):
    """Compress a face crop to PNG bytes so it can be stored in the database."""
    ok, buffer = cv2.imencode(".png", face)
    if not ok:
        raise ValueError("Could not encode face image.")
    return buffer.tobytes()


def decode_face(png_bytes):
    """Reverse of encode_face: PNG bytes -> grey-scale numpy image."""
    return cv2.imdecode(np.frombuffer(png_bytes, dtype=np.uint8), cv2.IMREAD_GRAYSCALE)


def match_face(face, stored, threshold=MATCH_THRESHOLD):
    """
    Compare `face` with all stored samples.

    `stored` is a list of (user_id, png_bytes) pairs.
    Returns (user_id, distance, is_match). user_id is None when nothing is enrolled.
    """
    if not stored:
        return None, None, False

    images = [decode_face(png) for _, png in stored]
    labels = np.array([user_id for user_id, _ in stored], dtype=np.int32)

    recognizer = cv2.face.LBPHFaceRecognizer_create(radius=1, neighbors=8, grid_x=8, grid_y=8)
    recognizer.train(images, labels)            # "learn" every enrolled face
    label, distance = recognizer.predict(face)  # closest enrolled face + its distance
    return int(label), float(distance), distance <= threshold


def describe_distance(distance, threshold=MATCH_THRESHOLD):
    """Turn a raw LBPH distance into words a responder can understand."""
    if distance <= threshold * 0.7:
        return "Strong"
    if distance <= threshold:
        return "Possible"
    return "Weak"


# --------------------------------------------------------------------------- #
# 2b. LIVE VIDEO + GROUP RECOGNITION (pure functions, no database)
# --------------------------------------------------------------------------- #
MIN_FACE_PIXELS_GROUP = 60       # in group mode, accept smaller (further away) faces
MAX_FACES_PER_FRAME = 12         # safety limit per video frame
# Live video is lower quality than a posed photo, so the live threshold is STRICTER (lower).
LIVE_THRESHOLD = float(os.environ.get("FACE_LIVE_THRESHOLD", "60"))
# The same person is logged at most once per camera in this many seconds (default 5 minutes).
SIGHTING_WINDOW_SECONDS = int(os.environ.get("FACE_SIGHTING_WINDOW", "300"))
_REG_PATTERN = re.compile(r"^[A-Z0-9][A-Z0-9/\-_. ]{2,39}$")


def prepare_face(gray, box):
    """Cut one face out of a grey frame and normalise it exactly like a registered face."""
    x, y, w, h = [int(v) for v in box]
    return cv2.equalizeHist(cv2.resize(gray[y:y + h, x:x + w], FACE_SIZE))


def detect_faces(gray, min_size):
    """All face boxes (x, y, w, h) in a grey image."""
    found = get_detector().detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(min_size, min_size))
    return [tuple(int(v) for v in box) for box in found]


class FaceMatcher:
    """
    A trained LBPH recogniser that can be reused for many video frames.
    Training is the slow part, so we do it once and then only call predict().
    """

    def __init__(self, stored):
        self.empty = not stored
        self.recognizer = None
        if stored:
            images = [decode_face(png) for _, png in stored]
            labels = np.array([user_id for user_id, _ in stored], dtype=np.int32)
            self.recognizer = cv2.face.LBPHFaceRecognizer_create(radius=1, neighbors=8, grid_x=8, grid_y=8)
            self.recognizer.train(images, labels)

    def predict(self, face):
        """(user_id, distance) of the closest registered face, or (None, None) if nobody is registered."""
        if self.empty:
            return None, None
        label, distance = self.recognizer.predict(face)
        return int(label), float(distance)


def match_face(face, stored, threshold=MATCH_THRESHOLD):
    """
    Compare `face` with all stored samples.

    `stored` is a list of (user_id, png_bytes) pairs.
    Returns (user_id, distance, is_match). user_id is None when nothing is enrolled.
    """
    user_id, distance = FaceMatcher(stored).predict(face)
    if user_id is None:
        return None, None, False
    return user_id, distance, distance <= threshold


def identify_faces(image, matcher, threshold=LIVE_THRESHOLD, group=True):
    """
    Look at ONE video frame and say who each face is.

    group=True  : every face (up to 12), biggest first
    group=False : only the biggest face

    Returns a list of dicts: box (x, y, w, h in pixels), user_id, distance, matched.
    A face that is not confidently matched gets user_id None: we never reveal the
    "closest" person for a stranger, and nothing about unknown faces is kept.
    """
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    boxes = detect_faces(gray, MIN_FACE_PIXELS_GROUP if group else MIN_FACE_PIXELS)
    boxes.sort(key=lambda b: b[2] * b[3], reverse=True)
    boxes = boxes[:MAX_FACES_PER_FRAME] if group else boxes[:1]

    results = []
    for box in boxes:
        user_id, distance = matcher.predict(prepare_face(gray, box))
        matched = user_id is not None and distance <= threshold
        results.append({"box": box, "user_id": user_id if matched else None, "distance": distance, "matched": matched})

    # One person cannot be in two places in the same frame: keep the closest match only.
    best = {}
    for result in results:
        if result["matched"] and (result["user_id"] not in best or result["distance"] < best[result["user_id"]]["distance"]):
            best[result["user_id"]] = result
    for result in results:
        if result["matched"] and best[result["user_id"]] is not result:
            result["matched"], result["user_id"] = False, None
    return results


def clean_reg_number(raw):
    """Tidy a registration/matric number. Returns (value or None, error or None). Blank is allowed."""
    raw = " ".join((raw or "").split()).upper()
    if not raw:
        return None, None
    if not _REG_PATTERN.match(raw):
        return None, "Reg number: 3 to 40 characters using letters, digits and / - _ . only."
    return raw, None


def should_log_sighting(last_seen, now, window=SIGHTING_WINDOW_SECONDS):
    """True if this person has not been logged at this camera within the last `window` seconds."""
    return last_seen is None or (now - last_seen).total_seconds() >= window


def csv_safe(value):
    """Stop spreadsheet formulas: a cell starting with = + - @ would run as a formula in Excel."""
    text = str(value if value is not None else "")
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


# --------------------------------------------------------------------------- #
# 3. PAGE TEMPLATES (kept inside this file so nothing else needs editing)
# --------------------------------------------------------------------------- #
_HEAD = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} - GuardianLink NG</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
</head><body class="bg-light">
<nav class="navbar navbar-dark bg-dark mb-4"><div class="container">
  <a class="navbar-brand" href="{{ url_for('index') }}">GuardianLink NG</a>
  <div class="d-flex gap-3">
    <a class="text-white" href="{{ url_for('dashboard') }}">Dashboard</a>
    <a class="text-white" href="{{ url_for('face.face_home') }}">My face ID</a>
    {% if user and user.role in ['responder','admin'] %}
    <a class="text-white" href="{{ url_for('face.face_identify') }}">Identify face</a>
    <a class="text-white" href="{{ url_for('face.face_live') }}">Live ID</a>
    <a class="text-white" href="{{ url_for('face.face_log') }}">Face log</a>
    <a class="text-white" href="/channels">Channels</a>{% endif %}
  </div></div></nav>
<div class="container" style="max-width:760px">
{% with messages = get_flashed_messages(with_categories=true) %}
  {% for category, message in messages %}<div class="alert alert-{{ category }}">{{ message }}</div>{% endfor %}
{% endwith %}
"""
_FOOT = "</div></body></html>"

_HOME = """
<h3>My face ID</h3>
<p class="text-muted">Face data is biometric and sensitive. Enrolling is optional, and you can delete it at any time.</p>
<div class="card mb-3"><div class="card-body">
  <p class="mb-1">Stored face pictures: <strong>{{ count }}</strong> of {{ max_samples }}</p>
  <p class="mb-2">Registration / matric number: <strong>{{ reg or 'not set' }}</strong></p>
  <a class="btn btn-primary" href="{{ url_for('face.face_enroll') }}">{{ 'Add another picture' if count else 'Register my face' }}</a>
  {% if count %}
  <form class="d-inline" method="post" action="{{ url_for('face.face_delete') }}"
        onsubmit="return confirm('Delete all your stored face pictures?');">
    <button class="btn btn-outline-danger">Delete my face data</button>
  </form>{% endif %}
</div></div>
"""

# The same camera widget is used by enrol and identify; only the button text and
# the URL it posts to change.
_CAMERA = """
<div class="card"><div class="card-body text-center">
  <video id="video" autoplay playsinline muted style="width:100%;max-width:420px;border-radius:8px;background:#000"></video>
  <canvas id="canvas" class="d-none"></canvas>
  <p id="camera-note" class="text-muted small mt-2"></p>
  <button id="capture" class="btn btn-primary">{{ button_text }}</button>
  <div class="mt-3"><label class="form-label small">No camera? Upload a clear, front-facing photo:</label>
    <input id="file" type="file" accept="image/*" class="form-control"></div>
  <div id="result" class="mt-3"></div>
</div></div>
<script>
const video = document.getElementById('video');
const canvas = document.getElementById('canvas');
const result = document.getElementById('result');
const note = document.getElementById('camera-note');

// Ask the browser for the camera (works on https:// or http://localhost only).
navigator.mediaDevices.getUserMedia({ video: { facingMode: 'user' } })
  .then(stream => { video.srcObject = stream; })
  .catch(() => { note.textContent = 'Camera unavailable - use the upload box instead.'; });

function show(html, type) { result.innerHTML = '<div class="alert alert-' + type + '">' + html + '</div>'; }

// Send one picture (a data-URL string) to the server and show the answer.
async function send(dataUrl) {
  const body = { image: dataUrl };
  {% if needs_consent %}body.consent = document.getElementById('consent').checked;
  body.reg_number = document.getElementById('reg').value;{% endif %}
  show('Working...', 'secondary');
  const response = await fetch('{{ post_url }}', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
  });
  const data = await response.json();
  show(data.message, data.ok ? 'success' : 'danger');
}

// Draw the current video frame onto the hidden canvas and turn it into a JPEG.
document.getElementById('capture').onclick = () => {
  if (!video.videoWidth) { show('Camera is not ready yet.', 'warning'); return; }
  canvas.width = video.videoWidth; canvas.height = video.videoHeight;
  canvas.getContext('2d').drawImage(video, 0, 0);
  send(canvas.toDataURL('image/jpeg', 0.9));
};

// Uploaded photo: read it as a data-URL and send it the same way.
document.getElementById('file').onchange = event => {
  const file = event.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => send(reader.result);
  reader.readAsDataURL(file);
};
</script>
"""

_ENROL = """
<h3>Register my face</h3>
<div class="form-check mb-3">
  <input class="form-check-input" type="checkbox" id="consent">
  <label class="form-check-label" for="consent">
    I consent to GuardianLink NG storing a cropped picture of my face so authorised responders
    can identify me. I understand I can delete it at any time.
  </label>
</div>
<div class="mb-3">
  <label class="form-label" for="reg">Registration / matric number (optional)</label>
  <input id="reg" class="form-control" maxlength="40" placeholder="e.g. NEU/23/24/SEN/00665">
</div>
""" + _CAMERA + """<p class="small text-muted mt-3">Tip: take 2-3 pictures (straight, slightly left, slightly right) in good light.</p>"""

_IDENTIFY = """
<h3>Identify a face</h3>
<div class="alert alert-warning small">
  A result is decision-support only, not proof of identity. Confirm through official channels.
  Every search is logged.
</div>
""" + _CAMERA


_LIVE = """
<h3>Live face identification</h3>
<div class="alert alert-warning small">
  Only people who registered and agreed can be named. Everyone else shows as <strong>Unknown</strong> and is never saved.
  Video frames are checked in memory and thrown away. A name is a lead to confirm, not proof of identity.
</div>
<div class="row g-2 mb-2">
  <div class="col-md-5"><select id="mode" class="form-select">
    <option value="group">Group: identify every face</option>
    <option value="single">One person: biggest face only</option></select></div>
  <div class="col-md-4"><input id="camera-name" class="form-control" value="Camera 1" maxlength="60" placeholder="Camera / place name"></div>
  <div class="col-md-3 d-flex align-items-center"><div class="form-check">
    <input class="form-check-input" type="checkbox" id="logit"><label class="form-check-label" for="logit">Log recognised people</label></div></div>
</div>
<div class="mb-2"><button id="toggle" class="btn btn-primary">Start camera</button><span id="state" class="small text-muted ms-2"></span></div>
<div style="position:relative;max-width:640px">
  <video id="video" autoplay playsinline muted style="width:100%;border-radius:8px;background:#000"></video>
  <canvas id="overlay" style="position:absolute;left:0;top:0;width:100%;height:100%"></canvas>
</div>
<h6 class="mt-3">Recognised now</h6>
<ul id="people" class="list-group mb-3"></ul>
<script>
const video = document.getElementById('video');
const overlay = document.getElementById('overlay');
const people = document.getElementById('people');
const stateEl = document.getElementById('state');
const toggle = document.getElementById('toggle');
const grab = document.createElement('canvas');      // small hidden canvas used to copy one frame
let stream = null, timer = null, busy = false;

async function start() {
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'user' } });
    video.srcObject = stream;
    toggle.textContent = 'Stop camera';
    stateEl.textContent = 'Running...';
    timer = setInterval(tick, 1200);                 // check one frame about every 1.2 seconds
  } catch (e) { stateEl.textContent = 'Camera unavailable.'; }
}
function stop() {
  clearInterval(timer); timer = null;
  if (stream) stream.getTracks().forEach(t => t.stop());
  stream = null; video.srcObject = null;
  overlay.getContext('2d').clearRect(0, 0, overlay.width, overlay.height);
  people.textContent = '';
  toggle.textContent = 'Start camera'; stateEl.textContent = 'Stopped.';
}
toggle.onclick = () => (stream ? stop() : start());

// Copy the current video frame, send it to the server, draw the answer.
async function tick() {
  if (busy || !video.videoWidth) return;
  busy = true;
  try {
    const scale = Math.min(1, 640 / video.videoWidth);   // shrink big frames so it stays fast
    grab.width = Math.round(video.videoWidth * scale);
    grab.height = Math.round(video.videoHeight * scale);
    grab.getContext('2d').drawImage(video, 0, 0, grab.width, grab.height);
    const response = await fetch('{{ post_url }}', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        image: grab.toDataURL('image/jpeg', 0.7),
        group: document.getElementById('mode').value === 'group',
        log: document.getElementById('logit').checked,
        camera: document.getElementById('camera-name').value
      })
    });
    const data = await response.json();
    if (!response.ok) { stateEl.textContent = data.message || 'Error'; return; }
    draw(data);
  } catch (e) { stateEl.textContent = 'Connection problem.'; }
  finally { busy = false; }
}

// Draw a box and a label on each face. Text goes in with textContent/fillText, never as HTML.
function draw(data) {
  overlay.width = video.clientWidth; overlay.height = video.clientHeight;
  const ctx = overlay.getContext('2d');
  ctx.clearRect(0, 0, overlay.width, overlay.height);
  const sx = overlay.width / data.width, sy = overlay.height / data.height;
  ctx.lineWidth = 3; ctx.font = '16px sans-serif';
  people.textContent = '';
  data.faces.forEach(f => {
    const x = f.box[0] * sx, y = f.box[1] * sy, w = f.box[2] * sx, h = f.box[3] * sy;
    const color = f.matched ? '#00c853' : '#ff5252';
    const label = f.matched ? (f.name + (f.reg ? ' - ' + f.reg : '')) : 'Unknown';
    ctx.strokeStyle = color; ctx.strokeRect(x, y, w, h);
    ctx.fillStyle = color; ctx.fillRect(x, Math.max(0, y - 24), ctx.measureText(label).width + 10, 24);
    ctx.fillStyle = '#000'; ctx.fillText(label, x + 5, Math.max(16, y - 7));
    if (f.matched) {
      const item = document.createElement('li'); item.className = 'list-group-item';
      item.textContent = f.name + (f.reg ? ' (' + f.reg + ')' : '') + ' - ' + f.strength + ' match' + (f.logged ? ' - logged' : '');
      people.appendChild(item);
    }
  });
  stateEl.textContent = data.faces.length + ' face(s) found';
}
</script>
"""

_LOG = """
<h3>Face recognition log</h3>
<p class="text-muted small">Only registered, consenting people appear here. Unknown faces are never saved. Each person is logged at most once per camera in {{ window_minutes }} minutes.</p>
<a class="btn btn-sm btn-outline-secondary mb-2" href="{{ url_for('face.face_log_csv') }}">Download CSV</a>
<div class="table-responsive"><table class="table table-sm bg-white small">
<tr><th>Name</th><th>Reg number</th><th>Camera</th><th>Seen (UTC)</th><th>Match distance</th></tr>
{% for s, name, reg in rows %}<tr><td>{{ name }}</td><td>{{ reg or '-' }}</td><td>{{ s.camera }}</td><td>{{ s.seen_at.strftime('%d %b %Y %H:%M:%S') }}</td><td>{{ '%.1f'|format(s.distance) }}</td></tr>
{% else %}<tr><td colspan="5" class="text-muted">Nothing logged yet.</td></tr>{% endfor %}
</table></div><p class="text-muted small">Showing the latest 200.</p>
"""


# --------------------------------------------------------------------------- #
# 3b. FLOATING "FACE ID" BUTTONS (appear on every page, no template edits needed)
# --------------------------------------------------------------------------- #
_BUTTON_STYLE = ("display:inline-block;margin-left:8px;padding:10px 16px;border-radius:999px;"
                 "background:#0dcaf0;color:#000;font:600 14px sans-serif;text-decoration:none;"
                 "box-shadow:0 2px 10px rgba(0,0,0,.4)")


def add_face_buttons(response, show_identify=False):
    """
    Insert a small fixed button (bottom-right) just before </body> on normal HTML
    pages. `show_identify` adds a second button for responders/admins.
    Pages that are not HTML (JSON, images, PDFs) are left untouched.
    """
    if response.mimetype != "text/html" or response.direct_passthrough:
        return response
    html = response.get_data(as_text=True)
    if "</body>" not in html or 'id="face-fab"' in html:
        return response
    buttons = f'<a style="{_BUTTON_STYLE}" href="/face/">Face ID</a>'
    if show_identify:
        buttons += f'<a style="{_BUTTON_STYLE}" href="/face/identify">Identify face</a>'
        buttons += f'<a style="{_BUTTON_STYLE}" href="/face/live">Live ID</a>'
        buttons += f'<a style="{_BUTTON_STYLE}" href="/channels">Channels</a>'
    box = f'<div id="face-fab" style="position:fixed;right:16px;bottom:16px;z-index:9999;display:flex;flex-wrap:wrap;gap:8px;justify-content:flex-end;max-width:90vw">{buttons}</div>'
    response.set_data(html.replace("</body>", box + "</body>", 1))
    return response

# --------------------------------------------------------------------------- #
# 4. THE PLUG-IN: models + routes, attached to your existing app
# --------------------------------------------------------------------------- #
def init_face_module(app, db, User, login_required, responder_required, current_user):
    """
    Called once from app.py. We receive the app's own `db`, `User`, and login
    decorators so this file never has to import app.py (that would be circular).
    """

    # ---- database tables (created by db.create_all() in app.py) ----
    class FaceSample(db.Model):
        """One stored face picture. A user can have up to MAX_SAMPLES_PER_USER."""
        __tablename__ = "face_sample"
        id = db.Column(db.Integer, primary_key=True)
        user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
        image_png = db.Column(db.LargeBinary, nullable=False)           # the 200x200 grey crop
        consented_at = db.Column(db.DateTime, nullable=False)           # when consent was given
        created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    class FaceProfile(db.Model):
        """Registration / matric number of a person who enrolled their face."""
        __tablename__ = "face_profile"
        id = db.Column(db.Integer, primary_key=True)
        user_id = db.Column(db.Integer, db.ForeignKey("user.id"), unique=True, nullable=False)
        reg_number = db.Column(db.String(40), unique=True)
        updated_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    class FaceSighting(db.Model):
        """One 'this registered person was seen at this camera' record. Unknown faces are never stored."""
        __tablename__ = "face_sighting"
        id = db.Column(db.Integer, primary_key=True)
        user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
        camera = db.Column(db.String(60), nullable=False)
        distance = db.Column(db.Float, nullable=False)
        operator_id = db.Column(db.Integer, db.ForeignKey("user.id"))
        seen_at = db.Column(db.DateTime, nullable=False, index=True)

    class FaceAuditLog(db.Model):
        """Who did what with face data, and when."""
        __tablename__ = "face_audit_log"
        id = db.Column(db.Integer, primary_key=True)
        actor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
        action = db.Column(db.String(30), nullable=False)               # enrol / delete / identify
        detail = db.Column(db.String(255))
        created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    def log(action, detail=""):
        db.session.add(FaceAuditLog(actor_id=current_user().id, action=action, detail=detail[:255]))

    face = Blueprint("face", __name__, url_prefix="/face")

    def admin_required(view):
        """Face identification is administrator-only; responders may not search people."""
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user or user.role != "admin":
                flash("Administrator access is required for face-identification tools.", "danger")
                return redirect(url_for("index"))
            return view(*args, **kwargs)
        return wrapped

    # The trained recogniser is rebuilt only when the stored faces change (add/delete),
    # so live video does not retrain on every frame.
    matcher_cache = {"signature": None, "matcher": None}

    def get_matcher():
        ids = [row.id for row in FaceSample.query.with_entities(FaceSample.id).all()]
        signature = (len(ids), sum(ids), max(ids) if ids else 0)
        if matcher_cache["signature"] != signature:
            stored = [(s.user_id, decrypt_bytes(s.image_png)) for s in FaceSample.query.all()]
            matcher_cache.update(signature=signature, matcher=FaceMatcher(stored))
        return matcher_cache["matcher"]

    def reg_numbers(user_ids):
        if not user_ids:
            return {}
        return {p.user_id: p.reg_number for p in FaceProfile.query.filter(FaceProfile.user_id.in_(list(user_ids))).all()}

    def page(title, body, **context):
        """Render a page from the template strings above."""
        return render_template_string(_HEAD + body + _FOOT, title=title, user=current_user(), **context)

    # ---- /face : status page for the signed-in user ----
    @face.route("/")
    @login_required
    def face_home():
        count = FaceSample.query.filter_by(user_id=current_user().id).count()
        profile = FaceProfile.query.filter_by(user_id=current_user().id).first()
        return page("My face ID", _HOME, count=count, max_samples=MAX_SAMPLES_PER_USER,
                    reg=profile.reg_number if profile else None)

    # ---- /face/enroll : register a face ----
    @face.route("/enroll", methods=["GET", "POST"])
    @login_required
    def face_enroll():
        if request.method == "GET":
            return page("Register face", _ENROL, button_text="Capture and save",
                        post_url=url_for("face.face_enroll"), needs_consent=True)

        data = request.get_json(silent=True) or {}
        if not data.get("consent"):
            return jsonify(ok=False, message="Please tick the consent box first."), 400

        user = current_user()
        if FaceSample.query.filter_by(user_id=user.id).count() >= MAX_SAMPLES_PER_USER:
            return jsonify(ok=False, message=f"You already have {MAX_SAMPLES_PER_USER} pictures. Delete them to start again."), 400

        reg, reg_error = clean_reg_number(data.get("reg_number"))
        if reg_error:
            return jsonify(ok=False, message=reg_error), 400
        if reg and FaceProfile.query.filter(FaceProfile.reg_number == reg, FaceProfile.user_id != user.id).first():
            return jsonify(ok=False, message="That reg number is already registered to another person."), 400

        crop, error = extract_face(decode_image(data.get("image")), require_single=True)
        if error:
            return jsonify(ok=False, message=error), 400

        if reg:                                                    # save or update this person's reg number
            profile = FaceProfile.query.filter_by(user_id=user.id).first()
            if profile:
                profile.reg_number, profile.updated_at = reg, datetime.utcnow()
            else:
                db.session.add(FaceProfile(user_id=user.id, reg_number=reg))
        db.session.add(FaceSample(user_id=user.id, image_png=encrypt_bytes(encode_face(crop)), consented_at=datetime.utcnow()))
        log("enrol", f"user {user.id}")
        db.session.commit()
        count = FaceSample.query.filter_by(user_id=user.id).count()
        return jsonify(ok=True, message=f"Face saved ({count} of {MAX_SAMPLES_PER_USER}). Add a slightly different angle for better accuracy.")

    # ---- /face/delete : user erases their own face data ----
    @face.route("/delete", methods=["POST"])
    @login_required
    def face_delete():
        user = current_user()
        removed = FaceSample.query.filter_by(user_id=user.id).delete()
        log("delete", f"user {user.id} removed {removed} picture(s)")
        db.session.commit()
        flash("Your face data has been deleted.", "success")
        return redirect(url_for("face.face_home"))

    # ---- /face/identify : administrators only ----
    @face.route("/identify", methods=["GET", "POST"])
    @admin_required
    def face_identify():
        if request.method == "GET":
            return page("Identify face", _IDENTIFY, button_text="Capture and identify",
                        post_url=url_for("face.face_identify"), needs_consent=False)

        data = request.get_json(silent=True) or {}
        crop, error = extract_face(decode_image(data.get("image")))
        if error:
            return jsonify(ok=False, message=error), 400

        stored = [(s.user_id, decrypt_bytes(s.image_png)) for s in FaceSample.query.all()]
        user_id, distance, is_match = match_face(crop, stored)

        if user_id is None:
            return jsonify(ok=False, message="No faces are enrolled yet."), 404

        if not is_match:
            log("identify", "no match")
            db.session.commit()
            return jsonify(ok=False, message="No confident match found among enrolled users.")

        person = db.session.get(User, user_id)
        reg = reg_numbers([person.id]).get(person.id)
        log("identify", f"matched user {person.id} (distance {distance:.1f})")
        db.session.commit()
        return jsonify(
            ok=True,
            # escape(): a name containing HTML must never run as HTML in the responder's browser
            message=(f"<strong>{escape(person.full_name)}</strong> ({escape(person.email)}, {escape(person.role)}"
                     f"{', reg ' + str(escape(reg)) if reg else ''})<br>"
                     f"Match strength: <strong>{describe_distance(distance)}</strong> "
                     f"(distance {distance:.1f}; lower is closer). Verify before acting."),
        )

    # ---- /face/live : administrator-only webcam identification ----
    @face.route("/live", methods=["GET", "POST"])
    @admin_required
    def face_live():
        if request.method == "GET":
            return page("Live face ID", _LIVE, post_url=url_for("face.face_live"))

        data = request.get_json(silent=True) or {}
        frame = decode_image(data.get("image"))
        if frame is None:
            return jsonify(ok=False, message="Could not read the video frame."), 400

        group = bool(data.get("group"))
        results = identify_faces(frame, get_matcher(), LIVE_THRESHOLD, group)

        matched_ids = {r["user_id"] for r in results if r["matched"]}
        people = {u.id: u for u in User.query.filter(User.id.in_(list(matched_ids))).all()} if matched_ids else {}
        regs = reg_numbers(matched_ids)

        logged = set()
        if data.get("log") and matched_ids:
            camera = " ".join(str(data.get("camera") or "").split())[:60] or "Camera 1"
            now = datetime.utcnow()
            for r in results:
                if not r["matched"]:
                    continue
                last = (FaceSighting.query.filter_by(user_id=r["user_id"], camera=camera)
                        .order_by(FaceSighting.seen_at.desc()).first())
                if should_log_sighting(last.seen_at if last else None, now):
                    db.session.add(FaceSighting(user_id=r["user_id"], camera=camera, distance=r["distance"],
                                                operator_id=current_user().id, seen_at=now))
                    logged.add(r["user_id"])
            db.session.commit()

        faces = []
        for r in results:
            item = {"box": list(r["box"]), "matched": r["matched"]}
            if r["matched"]:
                item.update(name=people[r["user_id"]].full_name, reg=regs.get(r["user_id"]),
                            strength=describe_distance(r["distance"], LIVE_THRESHOLD),
                            logged=r["user_id"] in logged)
            faces.append(item)
        return jsonify(ok=True, width=int(frame.shape[1]), height=int(frame.shape[0]), faces=faces)

    # ---- /face/log : who was recognised, where and when ----
    def recent_sightings(limit):
        rows = FaceSighting.query.order_by(FaceSighting.seen_at.desc()).limit(limit).all()
        ids = {s.user_id for s in rows}
        names = {u.id: u.full_name for u in User.query.filter(User.id.in_(list(ids))).all()} if ids else {}
        regs = reg_numbers(ids)
        return [(s, names.get(s.user_id, "(deleted user)"), regs.get(s.user_id)) for s in rows]

    @face.route("/log")
    @admin_required
    def face_log():
        return page("Face log", _LOG, rows=recent_sightings(200), window_minutes=SIGHTING_WINDOW_SECONDS // 60)

    @face.route("/log.csv")
    @admin_required
    def face_log_csv():
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["Name", "Reg number", "Camera", "Seen at (UTC)", "Match distance"])
        for s, name, reg in recent_sightings(5000):
            writer.writerow([csv_safe(name), csv_safe(reg), csv_safe(s.camera),
                             s.seen_at.strftime("%Y-%m-%d %H:%M:%S"), f"{s.distance:.1f}"])
        return Response(out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=face-log.csv"})

    @app.after_request
    def show_face_buttons(response):
        """Runs after every request; adds the floating buttons to HTML pages."""
        try:
            who = current_user()
            return add_face_buttons(response, show_identify=bool(who and who.role == "admin"))
        except Exception:
            return response     # never let a cosmetic button break a page

    app.register_blueprint(face)
    return FaceSample, FaceAuditLog
