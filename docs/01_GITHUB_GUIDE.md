# Push GuardianLink to GitHub

## 1. Create a private repository
On github.com choose **New repository**, name it `guardianlink-ng`, set it to **Private**, and do not add a README. This is a security project, so keep it private until it has been reviewed.

## 2. Check what will be uploaded
```powershell
cd C:\Users\HP\Downloads\cloud
git init
git add .
git status
```
The list must NOT contain `securealert.db`, `uploads/`, `.venv/` or `.env`. The database holds accounts and face data. If one appears, run `git rm --cached <name>` and check that `.gitignore` is spelled with the leading dot.

## 3. Commit and push
```powershell
git commit -m "Face ID, security hardening, agency access"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/guardianlink-ng.git
git push -u origin main
```

## Problems
- **"Please tell me who you are":** `git config --global user.name "Your Name"` and `git config --global user.email "you@example.com"`, then commit again.
- **"remote origin already exists":** `git remote set-url origin https://github.com/YOUR-USERNAME/guardianlink-ng.git`.
- **Push rejected:** `git pull origin main --allow-unrelated-histories`, then push again.

## Later changes
```powershell
git add .
git commit -m "what you changed"
git push
```

## Never commit
Passwords, API keys (such as the SMS key), the database, uploaded evidence, face data. If you ever push a secret by accident, change that secret immediately. Deleting the file afterwards is not enough, because Git keeps history.
