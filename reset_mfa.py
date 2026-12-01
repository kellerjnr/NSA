"""
reset_mfa.py  -  LOCAL RECOVERY TOOL for GuardianLink NG

Clears the two-step login (MFA) of one account so you can sign in with the
password again and set up a new authenticator.

How to use (stop the app first with Ctrl+C):
    python reset_mfa.py                      -> resets admin@securealert.ng
    python reset_mfa.py someone@example.com  -> resets that account

WHO MAY RUN THIS: only a person who already controls the server and database.
Do not leave this file on a production server; there, an administrator uses the
"Reset MFA" button on /admin/agencies instead.
"""
import sys

from app import app, db, scope, User

email = (sys.argv[1] if len(sys.argv) > 1 else "admin@securealert.ng").strip().lower()

with app.app_context():
    user = User.query.filter_by(email=email).first()
    if not user:
        print(f"No account found with email {email}")
        sys.exit(1)

    profile = scope.profile_for(user)
    profile.mfa_enabled = False
    profile.totp_secret_enc = None
    profile.last_totp_step = 0
    db.session.commit()

    with app.test_request_context():          # lets the audit log read the request details
        scope.audit("mfa_reset_by_local_script", email, actor=user)

    print(f"Two-step login cleared for {email}. Start the app and sign in with your password.")
