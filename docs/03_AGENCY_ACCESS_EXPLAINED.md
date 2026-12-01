# Verified Agency Access: Explained (`agency_module.py`)

The goal: authorised security and emergency agencies can use GuardianLink, but only people you verified, only with a second login step, only for their region, and with every action recorded.

## 1. Accounts are created only by an administrator
Public registration always creates a **citizen**. At `/admin/agencies` an admin creates an agency account with: full name, official email, agency, unit, phone, **authority letter reference**, and an optional region. The system makes a random temporary password and shows it **once**. Tables: `agency_profile` (one extra row per responder or admin).

Admins can also **deactivate** a person (they are signed out on their next click) and **reset MFA** (lost phone).

## 2. Two-step login (MFA)
After the password, the user must enter a 6-digit code from an authenticator app.
- **How the code is made (TOTP, RFC 6238):** the phone and the server share a secret. Every 30 seconds both compute `HMAC-SHA1(secret, time/30)` and cut it down to 6 digits. `totp_code()` does this; `verify_totp()` accepts the previous, current and next step to allow clock drift.
- **No re-use:** `last_totp_step` is saved, so a code that was already used is refused.
- **Secret storage:** the shared secret is saved **encrypted**.
- **Setup:** `/mfa/setup` shows the key to type into the app and checks the first code. `/mfa/verify` asks for a code at each sign-in.
- **Switch:** `REQUIRE_MFA=1` forces it. It is on by default in production and off locally so testing is easier. Anyone who has set up MFA is always asked for it.

## 3. The gate (`agency_gate`)
Runs before every request. For responders and admins, in this order:
1. Account deactivated? Sign out.
2. Temporary password not yet changed? Go to `/account/password`.
3. MFA needed but not set up? Go to `/mfa/setup`.
4. MFA set up but not verified in this session? Go to `/mfa/verify`.

Only logout, static files, the health check and the MFA/password pages are reachable before that. New passwords must have at least 12 characters.

## 4. Least privilege (region limits)
An agency profile can have a bounding box: minimum and maximum latitude and longitude. Leave it blank for nationwide. Admins always see everything.
- `scope.incidents()` filters the responder case list.
- `scope.can_view()` blocks opening or updating cases and evidence outside the region.
- `scope.allows_point()` limits the live-location map.

A bounding box is a simple rectangle, so it only approximates a state. A later upgrade is to store real state or local-government boundaries.

## 5. Tamper-evident audit log
Table `audit_log`. After each sensitive action the system writes: time, who, action, target and IP. Each row stores the previous row's hash and its own hash (`SHA-256` of the previous hash plus the row's content).

If anyone edits or deletes a row, every hash after it stops matching. `/admin/audit` re-checks the whole chain and reports **intact** or the first broken entry number.

Recorded: login success/failure, MFA success/failure/setup/reset, password changes, agency account creation/deactivation, viewing the case list, a case brief, evidence, the live map, status changes, SOS, face enrol/search/delete, and alerts sent.

Limit: someone with full database control could rebuild the whole chain. For stronger proof, copy the latest hash to a separate system regularly.

## 6. Minimal secure SMS alerts
When an SOS or a high-priority report (kidnapping, armed robbery, violence) is created:
- active agency users whose region contains the location get: *"GuardianLink NG: new high-priority case #7. Sign in to view. Do not reply."*
- for an SOS, the citizen's trusted contact gets a short message to try to reach them and call 112.

No names, places or details are sent, because SMS is not private. Real sending uses Termii (`TERMII_API_KEY`, `TERMII_SENDER_ID`). Without the key it prints a dry-run line, so nothing is sent. Check Termii's current documentation and sender-ID approval before going live. Messages are sent in a background thread so the page does not wait.

## Important
This gives you the technical controls. It does **not** make you an approved system for any agency. See `04_ROADMAP_AND_PATH_TO_AGENCIES.md`.
