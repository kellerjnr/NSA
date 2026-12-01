# Security Hardening: Explained (`security_module.py`)

One line in `app.py` switches all of this on: `init_security(app)`. Your existing HTML templates are not edited.

## 1. Session hardening
| Setting | Meaning |
|---|---|
| `SESSION_COOKIE_SECURE` | The login cookie is sent only over HTTPS when `PRODUCTION=1` |
| `SESSION_COOKIE_HTTPONLY` | JavaScript on the page cannot read the cookie, so a script injection cannot steal it |
| `SESSION_COOKIE_SAMESITE=Lax` | The cookie is not sent on most cross-site requests |
| 30-minute lifetime | A signed-in session ends after 30 minutes of inactivity (`SESSION_MINUTES`) |

## 2. Security headers (added to every response)
| Header | Protects against |
|---|---|
| `X-Content-Type-Options: nosniff` | Browsers guessing a file's type and running an upload as a script |
| `X-Frame-Options: DENY` | Clickjacking (your site hidden inside another site's frame) |
| `Referrer-Policy: strict-origin-when-cross-origin` | Leaking full page addresses to other sites. Only your site's name is shared, which OpenStreetMap needs to accept map tile requests |
| `Permissions-Policy` | Only your own pages may use the camera and location |
| `Strict-Transport-Security` | Forces HTTPS (production only) |
| `Cache-Control: no-store` | Signed-in pages are not kept in browser cache, so the Back button after sign-out shows nothing private |

## 3. CSRF protection
**The attack:** you are signed in to GuardianLink; a malicious website makes your browser send a form to GuardianLink, and the server thinks it was you.
**The defence:** every session gets a secret random token. Every POST must carry it. A forged request from another site cannot know it.

How it works without editing your templates: after each HTML page is built, `secure_response` inserts a small script that (a) adds the token as a hidden field to every POST form, and (b) adds an `X-CSRF-Token` header to every `fetch()` and XMLHttpRequest that is not a GET. `csrf_protect` runs before each POST and returns **400** if the token is missing or wrong. The comparison uses `hmac.compare_digest`, which takes the same time however many characters match, so it cannot be guessed by timing.

If it ever blocks something that should work, set `CSRF_ENABLED=0` temporarily and tell me which page failed.

## 4. Rate limiting
`RATE_RULES` lists how many POSTs are allowed in a time window:

| Page | Limit |
|---|---|
| `/login` | 10 per minute (per IP and per email) |
| `/forgot-password` | 5 per 10 minutes |
| `/register` | 10 per hour |
| `/mfa/verify` | 8 per 5 minutes |
| `/face/enroll` | 15 per 10 minutes |
| `/face/identify` | 30 per 10 minutes |

`allow()` keeps a list of recent attempt times per key and forgets old ones. Too many attempts return **429**. Limits are stored in memory, so with several server processes each has its own count. For larger deployments use Redis.

## 5. Encryption helpers
`encrypt_bytes()` and `decrypt_bytes()` use Fernet (AES with an integrity check). The key comes from `DATA_ENCRYPTION_KEY` (or `SECRET_KEY` if that is missing). Encrypted data starts with `ENC1:` so older unencrypted rows still work.

**Used for:** stored face pictures and agency MFA secrets.
**Warning:** if you change or lose `DATA_ENCRYPTION_KEY`, data encrypted with it cannot be recovered. Keep a safe backup of the key, separate from the database.

## Not covered yet
Content-Security-Policy (needs a review of your templates' inline scripts), CAPTCHA, account lockout notices by email, malware scanning for uploads, and an independent penetration test.
