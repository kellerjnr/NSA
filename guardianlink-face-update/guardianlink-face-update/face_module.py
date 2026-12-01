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
import os
from datetime import datetime

import cv2
import numpy as np
from flask import Blueprint, flash, jsonify, redirect, render_template_string, request, url_for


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


def describe_distance(distance):
    """Turn a raw LBPH distance into words a responder can understand."""
    if distance <= MATCH_THRESHOLD * 0.7:
        return "Strong"
    if distance <= MATCH_THRESHOLD:
        return "Possible"
    return "Weak"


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
    <a class="text-white" href="{{ url_for('face.face_identify') }}">Identify face</a>{% endif %}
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
  {% if needs_consent %}body.consent = document.getElementById('consent').checked;{% endif %}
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
""" + _CAMERA + """<p class="small text-muted mt-3">Tip: take 2-3 pictures (straight, slightly left, slightly right) in good light.</p>"""

_IDENTIFY = """
<h3>Identify a face</h3>
<div class="alert alert-warning small">
  A result is decision-support only, not proof of identity. Confirm through official channels.
  Every search is logged.
</div>
""" + _CAMERA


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

    def page(title, body, **context):
        """Render a page from the template strings above."""
        return render_template_string(_HEAD + body + _FOOT, title=title, user=current_user(), **context)

    # ---- /face : status page for the signed-in user ----
    @face.route("/")
    @login_required
    def face_home():
        count = FaceSample.query.filter_by(user_id=current_user().id).count()
        return page("My face ID", _HOME, count=count, max_samples=MAX_SAMPLES_PER_USER)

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

        crop, error = extract_face(decode_image(data.get("image")), require_single=True)
        if error:
            return jsonify(ok=False, message=error), 400

        db.session.add(FaceSample(user_id=user.id, image_png=encode_face(crop), consented_at=datetime.utcnow()))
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

    # ---- /face/identify : responders/admins look somebody up ----
    @face.route("/identify", methods=["GET", "POST"])
    @responder_required
    def face_identify():
        if request.method == "GET":
            return page("Identify face", _IDENTIFY, button_text="Capture and identify",
                        post_url=url_for("face.face_identify"), needs_consent=False)

        data = request.get_json(silent=True) or {}
        crop, error = extract_face(decode_image(data.get("image")))
        if error:
            return jsonify(ok=False, message=error), 400

        stored = [(s.user_id, s.image_png) for s in FaceSample.query.all()]
        user_id, distance, is_match = match_face(crop, stored)

        if user_id is None:
            return jsonify(ok=False, message="No faces are enrolled yet."), 404

        if not is_match:
            log("identify", "no match")
            db.session.commit()
            return jsonify(ok=False, message="No confident match found among enrolled users.")

        person = db.session.get(User, user_id)
        log("identify", f"matched user {person.id} (distance {distance:.1f})")
        db.session.commit()
        return jsonify(
            ok=True,
            message=(f"<strong>{person.full_name}</strong> ({person.email}, {person.role})<br>"
                     f"Match strength: <strong>{describe_distance(distance)}</strong> "
                     f"(distance {distance:.1f}; lower is closer). Verify before acting."),
        )

    app.register_blueprint(face)
    return FaceSample, FaceAuditLog
