# Live Webcam Face Recognition: Explained (inside `face_module.py`)

Lets an authorised responder or admin point a webcam at one person or a whole group and see **who is registered**, with their **name and reg number**, and optionally keep a **log**.

## The rules it follows
| Rule | How it is enforced |
|---|---|
| Registered people only | A face is named only if it matches someone who registered and ticked the consent box |
| Strangers stay anonymous | Anyone else shows as **Unknown**. The system never says who they "look like" and saves nothing about them |
| No video is stored | Each frame is checked in memory and thrown away |
| Only authorised users | `/face/live`, `/face/log` need a responder/admin account (with two-step login when enabled) |
| Everything accountable | Opening the live page, viewing or exporting the log, are recorded in the audit log |

## What was added
**Registration number.** The register page has an optional box for the reg/matric number. `clean_reg_number()` tidies it (upper case, 3-40 characters, letters/digits and `/ - _ .`). A number cannot belong to two people. It is saved in the new table `face_profile`.

**Live page `/face/live`.**
1. The browser opens the webcam and, about every 1.2 seconds, copies one frame (shrunk to at most 640 pixels wide) and sends it to the server.
2. `identify_faces()` finds the faces. **Group** mode checks every face (up to 12, biggest first, down to 60 pixels wide). **One person** mode checks only the biggest face (at least 80 pixels).
3. Each face is cut out, resized to 200x200 and contrast-normalised (`prepare_face`), exactly like a registered face, then compared by the LBPH recogniser.
4. A face is a match only if its distance is at most `LIVE_THRESHOLD` (default **60**, stricter than the normal 70, because video is lower quality).
5. If the same registered person matches two faces in one frame, only the closest keeps the name.
6. The page draws a green box and "Name - Reg" on matches and a red box with "Unknown" on the rest. Text is drawn with `fillText`/`textContent`, never as HTML.

**Speed.** `FaceMatcher` trains the recogniser once and `get_matcher()` reuses it. It is rebuilt only when faces are added or deleted, so video frames only run the fast `predict` step.

**Log `/face/log` (+ CSV download).** If "Log recognised people" is ticked, each recognised person is saved in `face_sighting` with camera name, time and distance. `should_log_sighting()` writes them at most once per camera per `SIGHTING_WINDOW` (default 300 seconds = 5 minutes), so one person is not logged 30 times a second. The CSV is protected against spreadsheet formula injection (`csv_safe`).

**Security fix included.** The one-photo "Identify" result is shown as HTML, so names are now escaped (`escape()`). Before, a user who registered with a name containing HTML could have run it in a responder's browser.

## Settings (environment variables)
| Variable | Default | Meaning |
|---|---|---|
| `FACE_LIVE_THRESHOLD` | 60 | Lower = stricter live matching |
| `FACE_MATCH_THRESHOLD` | 70 | One-photo matching |
| `FACE_SIGHTING_WINDOW` | 300 | Seconds before the same person is logged again at the same camera |

## How to try it
1. Register at `/face/` (consent box, your reg number, 2 or 3 pictures in good light). Do it for a friend or two as well.
2. Sign in as a responder/admin and open **Live ID** (menu or the blue button).
3. Choose **Group**, click **Start camera**. Registered people get green boxes with name and reg number; others show **Unknown**.
4. Tick **Log recognised people**, give the camera a name (for example "Lab 2"), then open **Face log**.

## Honest limits (say these in your defence)
- LBPH is a classic method. It works best with a **front-facing, well-lit, close** face, and gets worse with distance, side angles, hats, shadows and motion. Expect missed matches and, rarely, wrong matches.
- A name is a **lead to confirm**, never proof. Do not use it alone to deny someone entry or accuse them.
- A **photo held up** to the camera can fool it (no liveness check).
- A modern model (OpenCV YuNet + SFace, or InsightFace) is much more accurate and is the planned upgrade for Project Two.
- Use it for **consenting, registered** groups (class attendance, a lab, a registered security team). Using it to identify or follow ordinary people in public would be surveillance and likely breach the **Nigeria Data Protection Act 2023**.
