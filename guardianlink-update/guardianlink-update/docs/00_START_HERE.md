# GuardianLink NG: Start Here

This folder explains everything that was added to your project and why. Read the files in order.

| File | What it explains |
|---|---|
| `01_GITHUB_GUIDE.md` | How to push the project to GitHub safely |
| `02_SECURITY_EXPLAINED.md` | CSRF, rate limits, headers, sessions, encryption |
| `03_AGENCY_ACCESS_EXPLAINED.md` | Verified agency accounts, MFA, regions, audit log, SMS alerts |
| `04_ROADMAP_AND_PATH_TO_AGENCIES.md` | What is NOT built yet, and the honest route to real agency use |
| `05_FACE_RECOGNITION_EXPLAINED.md` | The face registration and identification feature |
| `06_SECURE_CHANNELS_EXPLAINED.md` | Encrypted team chat for verified agency users |
| `07_LIVE_FACE_RECOGNITION_EXPLAINED.md` | Live webcam recognition, group mode, reg numbers, face log |

## Files added or changed

| File | Status | Purpose |
|---|---|---|
| `face_module.py` | Updated | Face registration/identification, reg numbers, live webcam + group recognition, face log |
| `security_module.py` | **New** | Security hardening + encryption helpers |
| `agency_module.py` | **New** | Agency accounts, MFA, regions, audit log, SMS |
| `channels_module.py` | **New** | Secure channels (team chat) |
| `app.py` | Changed | Loads the three modules; responder routes now respect regions |
| `requirements.txt` | Changed | Added `cryptography` (and OpenCV earlier) |
| `render.yaml` | Changed | Adds `PRODUCTION`, `DATA_ENCRYPTION_KEY`, SMS settings |

## Run it

After copying the files over your project:

```powershell
cd C:\Users\HP\Downloads\cloud
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

`pip install` is needed again because `cryptography` was added.

## Try the new features locally

1. **Turn on mandatory two-step login for testing.** Stop the app, then run:
   ```powershell
   $env:REQUIRE_MFA="1"
   python app.py
   ```
2. Sign in as `admin@securealert.ng` / `Admin123!`. You are sent to **/mfa/setup**. Add the key to an authenticator app on your phone, enter the 6-digit code, and you are in.
3. Open `http://127.0.0.1:5000/admin/agencies`. Create an agency account. Copy the temporary password shown once.
4. Sign out. Sign in as the new person. You must change the password, then set up MFA.
5. Open `http://127.0.0.1:5000/admin/audit` as admin. You will see every action and a "chain intact" message.
6. Open `http://127.0.0.1:5000/channels`, create a channel, add the second agency user, and chat between two browser windows.
7. Give the new agency account a small region (for example a box around a test area) and compare which cases it sees against the admin.

The Windows clock must be correct, or authenticator codes will fail.

## What was tested

Tested with automated checks: the 6-digit code algorithm (against the official test values), the audit hash chain (editing or deleting an entry is detected), encryption, CSRF blocking, rate limiting, region logic, phone formatting, and rendering of every new page.

**Not tested here:** the full app with its database, your own templates, the camera and face detection, and real SMS sending. Those need your computer. If something fails, send me the error.
