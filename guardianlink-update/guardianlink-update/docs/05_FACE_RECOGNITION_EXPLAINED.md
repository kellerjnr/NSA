# Face Registration & Identification: Explained

Everything for this feature lives in **one new file, `face_module.py`**. Your existing `app.py` only gained two lines (shown in section 1). This document explains every part of the code.

---

## 1. What changed in your existing files

| File | Change | Why |
|---|---|---|
| `face_module.py` | **New** | All face code is here |
| `app.py` | Added 2 lines (import + `init_face_module(...)`) before `db.create_all()` | Plugs the feature in and creates the new tables |
| `app.py` | Removed the duplicate `if __name__ == "__main__":` block | The second block could never run because the first `app.run()` never returns |
| `requirements.txt` | Added `opencv-contrib-python-headless` and `numpy` | The libraries that detect and compare faces |
| `_python-version` → `.python-version` | Renamed, now `3.12.8` | Render only reads the dotted name; 3.14 is too new for some packages |
| `_gitignore` → `.gitignore` | Renamed | Git only reads the dotted name, so your database was not being ignored |

The two lines in `app.py`:

```python
from face_module import init_face_module
init_face_module(app, db, User, login_required, responder_required, current_user)
```

We pass in the app's own `db`, `User` and login decorators instead of importing `app.py` from `face_module.py`. Importing it back would create a circular import.

---

## 2. The big picture

```
ENROL   camera -> find face -> crop/clean -> store in database
IDENTIFY camera -> find face -> crop/clean -> compare with all stored faces -> closest match or "no match"
```

Two OpenCV tools do the work:

* **Haar cascade** finds *where* a face is in a picture.
* **LBPH recogniser** decides *whose* face it is. It describes the texture pattern of a face as a histogram and measures the **distance** between two faces. **Smaller distance = more alike.**

---

## 3. Settings (top of `face_module.py`)

| Setting | Meaning |
|---|---|
| `FACE_SIZE = (200, 200)` | Every face is resized to this so all stored faces are comparable |
| `MIN_FACE_PIXELS = 80` | Faces smaller than this are rejected (person too far away) |
| `MIN_SHARPNESS = 30` | Blurry pictures are rejected |
| `MAX_SAMPLES_PER_USER = 5` | Limits stored data per person |
| `MATCH_THRESHOLD = 70` | Distances above this count as "no match". Lower is stricter. Set the environment variable `FACE_MATCH_THRESHOLD` to change it without editing code |

---

## 4. The image functions, one by one

**`get_detector()`**: loads OpenCV's built-in frontal-face Haar cascade the first time it is needed and keeps it in memory. If the file is missing (wrong OpenCV build) it stops with a clear message instead of failing silently.

**`decode_image(data)`**: the browser sends the picture as text (a base64 "data URL"). This strips the `data:image/jpeg;base64,` prefix, decodes the text back to bytes, and `cv2.imdecode` turns the bytes into an image. Returns `None` for anything that is not an image.

**`extract_face(image, require_single)`**
1. Converts the picture to grey-scale (recognition does not need colour).
2. Runs the detector. No face gives an error message.
3. When enrolling (`require_single=True`) more than one face is rejected, so nobody can store someone else's face under their own account.
4. Picks the largest face and crops it.
5. Checks sharpness using the variance of the Laplacian (blurry images have low variance).
6. Resizes to 200x200 and applies `equalizeHist`, which evens out lighting differences.

**`encode_face(face)` / `decode_face(png_bytes)`**: convert the crop to and from PNG bytes. We store only this small cropped grey picture, never the original photo.

**`match_face(face, stored)`**
1. `stored` is a list of `(user_id, png_bytes)`.
2. Builds the LBPH recogniser and calls `train(images, labels)`, using the **user id as the label**.
3. `predict(face)` returns the closest label and its distance.
4. It is a match only if `distance <= MATCH_THRESHOLD`.

The recogniser is retrained on each search. That is simple and fine for a prototype with a few hundred faces. For thousands, train once and cache the model.

**`describe_distance(distance)`**: converts the number to words: *Strong* (at most 70% of the threshold), *Possible* (up to the threshold), *Weak* (above it).

---

## 5. Database tables

Created by `init_face_module` and built by your existing `db.create_all()`.

**`face_sample`**: `user_id` (who), `image_png` (the 200x200 crop), `consented_at` (when they agreed), `created_at`.

**`face_audit_log`**: `actor_id` (who did it), `action` (`enrol`, `delete`, `identify`), `detail`, `created_at`. This is your accountability trail for sensitive data.

The small `log()` helper adds an audit row for each action.

---

## 6. The routes (web addresses)

| URL | Who | What it does |
|---|---|---|
| `/face/` | Any signed-in user | Shows how many pictures you have stored; buttons to register or delete |
| `/face/enroll` GET | Signed-in user | Camera page with a consent checkbox |
| `/face/enroll` POST | Signed-in user | Checks consent and the 5-picture limit, extracts one face, stores it, logs it |
| `/face/delete` POST | Signed-in user | Deletes only your own pictures and logs it |
| `/face/identify` GET/POST | **Responder/admin only** | Camera page, then compares the captured face with all enrolled faces and reports the closest match |

`@login_required` and `@responder_required` are your existing decorators, so permissions behave exactly like the rest of GuardianLink.

---

## 7. The page templates

They are Python strings at the top of the file, so you do not need to touch your `templates/` folder.

* `_HEAD` / `_FOOT`: page frame with Bootstrap styling, navigation, and flash messages.
* `_CAMERA`: the shared camera widget. The JavaScript:
  * `getUserMedia` asks permission to use the camera (works on `https://` or `localhost`);
  * the **capture** button draws the current video frame onto a hidden canvas and converts it to a JPEG data URL;
  * the **upload** box does the same with a chosen file via `FileReader`;
  * `send()` posts the picture as JSON and shows the server's message.
* `_ENROL` / `_IDENTIFY` / `_HOME`: the specific pages built on that frame.

To add a link in your own menu, put `<a href="/face/">My face ID</a>` in your `base.html`.

---

## 8. How to test it

1. `pip install -r requirements.txt`
2. `python app.py`, then sign in at `http://127.0.0.1:5000/login`.
3. Go to `/face/`, register your face 2-3 times (different angles).
4. Sign out, sign in as `responder@securealert.ng`, go to `/face/identify`, and capture your face. You should see your name with "Strong" or "Possible".
5. Try someone who is not enrolled. You should get "No confident match".
6. Check the matching threshold: if it wrongly accepts strangers, lower `FACE_MATCH_THRESHOLD`; if it rejects you, raise it a little.

---

## 9. Honest limitations (include these in your report)

* LBPH is a classical method. It is lighting- and angle-sensitive and less accurate than deep-learning recognisers. It is suitable for a prototype, not for real law-enforcement use.
* A match is **decision-support, not proof**.
* One-to-many search can produce false matches, especially with few enrolled people. Always keep the threshold and human verification.
* Biometric data is sensitive under the Nigeria Data Protection Act 2023. This design is opt-in, records consent, allows deletion, restricts identification to responders/admins, and logs every search. Before real use you would still need a privacy assessment, encryption at rest, a retention policy and supervisor/legal approval.
* There is no CSRF protection or rate limiting yet (listed in your `DEPLOYMENT.md` as production work).
* Photos of a face can fool this system (no liveness detection).

---

## 10. Update: stored faces are now encrypted

`face_module.py` now calls `encrypt_bytes()` (from `security_module.py`) before saving each face picture and `decrypt_bytes()` before comparing. Anyone who copies the database sees unreadable data without the `DATA_ENCRYPTION_KEY`. Face pictures saved before this update still work, because unencrypted data is passed through unchanged. Face actions are also recorded in the tamper-evident audit log (see `03_AGENCY_ACCESS_EXPLAINED.md`).
