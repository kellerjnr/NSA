# Secure Channels: Explained (`channels_module.py`)

Private team chat for verified agency users (responders and admins). Citizens never see it.

## What it protects
| Protection | How |
|---|---|
| Only the right people | A channel is visible and readable only to its members. Non-members are not even told it exists (admins see the list so they can manage it) |
| Strong sign-in | Chat pages sit behind the same gate as every agency page: password change, two-step login, and deactivation |
| Encrypted storage | Each message is encrypted (`encrypt_bytes`) before it is saved and decrypted only when a member loads the channel |
| Region respect | Adding someone to a **case** channel is refused if the case is outside their region |
| Accountability | The audit log records channel created, opened, member added/removed, admin joined, archived, and every message sent. It records **who and where, never the words** |
| Auto-delete | Optional: messages older than N hours (1 to 720) are erased when the channel is next opened or used |
| Spam control | 30 messages per minute per person; messages up to 2000 characters |
| Safe display | Messages are drawn with `textContent`, so nobody can inject a script into the chat |

## Channel types
`general`, `region`, `agency`, `case`. The type is a label to help you organise, except for **case** channels, which are linked to a real case number and enforce region rules.

## Database tables
- `channel`: name, type, case number, auto-delete hours, archived flag, creator, time.
- `channel_member`: who is in which channel, who added them (one row per person per channel).
- `channel_message`: channel, sender, **encrypted** body, time.

## How the code works
- `clean_message`, `clean_channel_name`, `parse_expiry_hours`: check input before anything is saved.
- `agency_only` / `admin_only`: decorators that block citizens, and block non-admins from management pages.
- `open_channel_or_none`: the single check "is this person a member?" used by every read and write route.
- `purge_expired`: deletes messages past the channel's auto-delete time.
- Routes:
  - `/channels` lists your channels (admins can create one here).
  - `/channels/<id>` shows the chat and, for admins, the members.
  - `/channels/<id>/messages` is called by the page every 4 seconds to fetch new messages; the first call returns the latest 100.
  - `/channels/<id>/send` saves one message.
  - Admin routes: `join`, `members/add`, `members/<user>/remove`, `archive` (makes it read-only).
- The browser script uses **polling** (it asks every 4 seconds). It is simple and works on Render. Real-time WebSockets are a later upgrade.

## Honest limits
- **Not end-to-end encrypted.** The server must decrypt messages to show them, and anyone with both the database and your `DATA_ENCRYPTION_KEY` can read them. Use Signal, or a self-hosted Matrix server, for the most sensitive talks.
- Messages appear after up to 4 seconds. There are no push notifications, so someone must have the channel open.
- No file attachments, edits or deletes of single messages yet.
- Deleting a message through auto-delete leaves the audit entry that it was sent (without text).

## Try it
1. Start the app and sign in as admin (finish two-step login if you turned it on).
2. Click **Channels** (menu or the blue button, bottom-right), or go to `http://127.0.0.1:5000/channels`.
3. Create a channel, for example "Command room".
4. Create a second agency account (`/admin/agencies`) and add it to the channel with **Add member**.
5. Open the app in a private window as the second user and chat. Messages arrive within a few seconds.
6. Check `/admin/audit` to see the channel actions recorded.
