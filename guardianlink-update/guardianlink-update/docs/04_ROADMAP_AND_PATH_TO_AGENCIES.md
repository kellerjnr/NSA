# Roadmap and the Path to Real Agency Use

## Built so far
Incident reporting, SOS, live safety sessions, safety assistant, face registration and identification (encrypted), security hardening, admin-verified agency accounts with MFA, regional limits, a tamper-evident audit log, minimal SMS alerts, and encrypted secure channels (team chat).

## Not built yet (suggested order)
1. **Stronger face recognition:** a deep-learning model (OpenCV YuNet + SFace or InsightFace) and liveness detection against photo attacks.
2. **Production hardening:** database migrations, private storage for evidence, a Content-Security-Policy, Redis rate limits, real email for password resets, backups, error monitoring.
3. **Report quality:** duplicate-report merging, hoax scoring, human verification before response.
4. **Case workflow:** assignment, escalation timers, response notes, closing reports.
5. **Reach:** USSD/SMS reporting, Hausa/Yoruba/Igbo/Pidgin, installable phone app (PWA), offline support.
6. **Analytics:** hotspot maps and trend reports (rounded locations only for the public).
7. **Reporter protection:** stronger anonymity, safe handling of identifying evidence.
8. **Independent security test** by a qualified tester.

## Legal and trust checklist (before real users)
- **Nigeria Data Protection Act 2023:** face data is sensitive personal data. Do a data protection impact assessment, publish a privacy notice, keep consent records, set a retention period, and check whether you must register with the Nigeria Data Protection Commission. Speak to a Nigerian data-protection lawyer.
- **Keep face identification opt-in.** Never identify strangers or build a database of people who did not agree. False matches can ruin lives. Always treat a result as a lead to verify, not as proof.
- **Agency partnerships need written authority.** Do not claim any link to police, military or emergency agencies without a signed document.

## The honest route to the military and other agencies
1. **Pilot first:** a school, university campus, estate, or a local community security group.
2. **Measure:** response time, false alarms, user trust, reports resolved.
3. **Write a proposal:** problem, how it works, security controls (this folder), privacy approach, results of the pilot.
4. **Approach through proper channels:** an official letter, a university supervisor or mentor, or an organisation that already works with the agency.
5. **Expect vetting:** code review, security testing, data-hosting requirements (they may require servers inside Nigeria), and a signed agreement.
6. **Use the verified-account process in this project** for every agency user: written authority letter reference, official email, MFA, region limit, audit log.

## Safeguards against misuse
The system must never be usable to watch ordinary citizens, journalists, or activists. Keep location sharing opt-in and time-limited, keep face matching opt-in, log every access, and let people delete their own data.
