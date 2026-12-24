# StewardBooks Production Deployment Checklist (Nginx + Gunicorn)

## 1. Server Preparation
- [ ] Fresh Linux server (Ubuntu/Debian/RHEL recommended)
- [ ] Update system: `sudo apt update && sudo apt upgrade -y` (or equivalent)
- [ ] Install system dependencies:
  ```bash
  sudo apt install -y python3 python3-venv python3-pip gpg nginx certbot python3-certbot-nginx
  ```
- [ ] Create dedicated non-root user:
  ```bash
  sudo adduser --system --group --no-create-home --shell /usr/sbin/nologin stewardbooks
  ```
- [ ] Set up firewall (ufw/firewalld): allow SSH, HTTP(80), HTTPS(443)

## 2. Application Deployment
- [ ] Clone or copy the project to `/var/www/stewardbooks` (or `/opt/stewardbooks`)
  ```bash
  sudo mkdir -p /var/www/stewardbooks
  sudo chown stewardbooks:stewardbooks /var/www/stewardbooks
  sudo -u stewardbooks git clone <your-repo> /var/www/stewardbooks
  ```
- [ ] Create virtual environment as the app user:
  ```bash
  cd /var/www/stewardbooks
  sudo -u stewardbooks python3 -m venv .venv
  sudo -u stewardbooks .venv/bin/pip install -r requirements.txt gunicorn
  ```
- [ ] **Add `gunicorn` to `requirements.txt`** (recommended — update it now)
- [ ] Build CSS (if templates changed):
  ```bash
  sudo -u stewardbooks ./build-css.sh
  ```

## 3. Instance Directory & Secrets (CRITICAL)
- [ ] Create `instance/` with strict permissions:
  ```bash
  sudo -u stewardbooks mkdir -p instance/ledgers instance/gnupg
  sudo chmod 700 instance instance/gnupg instance/ledgers
  ```
- [ ] Generate secrets:
  - `SECRET_KEY`: Long random string (`openssl rand -hex 32`)
  - `ledger-gpg.key`: Random passphrase (`openssl rand -hex 32 > instance/ledger-gpg.key`)
  - `chmod 600 instance/ledger-gpg.key instance/secret.key`
- [ ] Copy existing `auth.db` and `ledgers/` data from your dev machine (if migrating)
  - `sudo chown -R stewardbooks:stewardbooks instance/`
  - `sudo chmod -R 600 instance/*`
  - `sudo chmod 700 instance/ledgers/*/`
- [ ] Verify GPG works: `sudo -u stewardbooks .venv/bin/python -c "from ledger import LedgerStore; print('GPG OK')"`

## 4. Production Configuration
Create `/var/www/stewardbooks/.env` (or use systemd EnvironmentFile):

```env
FLASK_ENV=production
SECRET_KEY=your-super-long-random-secret-here
PUBLIC_BASE_URL=https://books.yourdomain.com
SHOW_MAGIC_LINK=0
MAIL_TRANSPORT=smtp
SMTP_HOST=smtp.yourprovider.com
SMTP_PORT=587
SMTP_USER=your-app@domain.com
SMTP_PASSWORD=your-app-password
MAIL_FROM="StewardBooks <no-reply@yourdomain.com>"
SESSION_COOKIE_SECURE=True
DATABASE=instance/auth.db
LEDGER_DIR=instance/ledgers
LEDGER_GPG_PASSPHRASE_FILE=instance/ledger-gpg.key
```

- [ ] Set proper ownership: `chmod 600 .env && chown stewardbooks:stewardbooks .env`
- [ ] Update `app.py` if needed to load `.env` (or pass via systemd).

## 5. Web Server Setup (Nginx)
- [ ] Copy `deployment/nginx.conf.example` to `/etc/nginx/sites-available/stewardbooks`
- [ ] Edit domain name, paths, and proxy settings
- [ ] Enable site: `sudo ln -s /etc/nginx/sites-available/stewardbooks /etc/nginx/sites-enabled/`
- [ ] Obtain SSL certificate: `sudo certbot --nginx -d books.yourdomain.com`
- [ ] Test config: `sudo nginx -t && sudo systemctl reload nginx`

## 6. Application Service (Systemd + Gunicorn)
- [ ] Copy `deployment/stewardbooks.service` to `/etc/systemd/system/stewardbooks.service`
- [ ] Copy `deployment/.env.example` to `/var/www/stewardbooks/.env` and edit values
- [ ] `sudo systemctl daemon-reload`
- [ ] `sudo systemctl enable --now stewardbooks`
- [ ] Check status: `sudo systemctl status stewardbooks`
- [ ] View logs: `journalctl -u stewardbooks -f`

## 7. Post-Deployment QA Checklist
### Security & Config
- [ ] `SHOW_MAGIC_LINK=0` — magic links **not** displayed on confirmation page
- [ ] HTTPS everywhere + HSTS
- [ ] `SESSION_COOKIE_SECURE=True`, HttpOnly, SameSite=Strict/Lax
- [ ] `instance/` permissions are 700/600 — `ls -la instance/`
- [ ] Rate limiting on `/login`, `/register`, `/auth/verify` (add to Nginx)
- [ ] No debug mode enabled

### Functional Testing
- [ ] Registration + magic link flow works with **real email**
- [ ] Login works
- [ ] Dashboard loads with correct Kakeibo summary
- [ ] Create/edit transactions (expense, income, transfer)
- [ ] Accounts page: add, edit name/type/opening balance — balances update correctly
- [ ] Budgets: set limits, see spending report
- [ ] **Kakeibo review** (`/kakeibo`): plan editing, reflection answers, auto-classification, reclassification works
- [ ] Ledger download returns valid decrypted journal
- [ ] GPG checksum validation works (try tampering with .gpg file — should fail safely)

### Performance & Reliability
- [ ] Gunicorn running with 2-4 workers
- [ ] No errors in journalctl / nginx error log
- [ ] Static files (CSS) load correctly with proper caching
- [ ] App survives restart (`systemctl restart stewardbooks`)

### Backup & Maintenance
- [ ] Backup strategy: `instance/auth.db` + entire `instance/ledgers/` directory (daily)
- [ ] Test restore on another machine
- [ ] Monitoring: set up UptimeRobot or similar for the domain
- [ ] Fail2ban rules for auth endpoints (optional but recommended)

## Gotchas & Recommendations
- **GPG**: Must work under the `stewardbooks` user. Test decryption manually.
- **Permissions**: The app is very strict about `instance/` — most errors will be permission-related.
- **SMTP**: Use a proper transactional email service. Avoid localhost.
- **Ledger migration**: If moving from dev, copy the entire `ledgers/<hash>/` directory.
- **Scaling**: SQLite + single server is fine for personal use. For multi-user, reconsider storage.
- **Updates**: Pull changes → rebuild venv if deps change → restart service.
- **Logging**: Consider adding proper logging configuration in production.

## Quick Start Commands (after setup)
```bash
# Check service
sudo systemctl status stewardbooks
journalctl -u stewardbooks --since "10 min ago"

# Restart after changes
sudo systemctl restart stewardbooks

# Tail logs
sudo journalctl -u stewardbooks -f
```

---

**Prepared by OpenCode agent — Dec 2025**

Update this checklist as you complete each section. Ping me if you hit any issues during deployment.
