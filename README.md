# StewardBooks

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![GitHub stars](https://img.shields.io/github/stars/mikefoong/stewardbooks.svg)](https://github.com/mikefoong/stewardbooks/stargazers)

**A clean, mindful personal finance web app** built around the Japanese **Kakeibo** budgeting philosophy.

It focuses on intentional spending through monthly planning, categorized manual transaction entry, and structured end-of-month reflection — rather than automatic bank imports.

## Features

- Minimal, modern Tailwind CSS v4 interface (compiled locally, no CDN)
- Passwordless authentication via single-use email magic links
- Full Kakeibo monthly cycle with four non-negotiable spending groups (**Needs**, **Wants**, **Culture**, **Unexpected**), optional sub-categories, start-of-month planning, and four end-of-month reflection questions
- Rich **Kakeibo review** page that analyzes your ledger, drafts reflections, and lets you update plan + reclassify transactions in one form
- Manual daily transaction entry (expense, income, transfer) with per-entry editing
- Tracked accounts with live balances and opening balances
- Monthly budgets per Kakeibo subcategory with spending reports
- User profile page
- Strong security model (GPG encryption + checksums on all financial data)

## Architecture

StewardBooks uses a deliberate dual-storage design that prioritizes **portability, auditability, and security**:

- **Backend**: Flask (Python) + Jinja2
- **Frontend**: Tailwind CSS v4 (pre-compiled with standalone CLI)
- **Auth**: Passwordless magic links (hashed, single-use, expiring)
- **Data**:
  - **SQLite** (`instance/auth.db`): Users, magic link tokens, profiles
  - **Ledger Journals**: All accounting, budgets, account metadata, and Kakeibo plans/reflections are stored in standard **Ledger-CLI** double-entry format. Each is GPG AES-256 encrypted per user with a sidecar SHA-256 checksum (verified on every read). Data is written atomically.
- **Core Logic**: `ledger.py` contains a custom parser, Kakeibo calculations, GPG handling, account rename migration, validation, and report generation. The journal is the single source of truth and remains fully compatible with the `ledger` CLI.
- **Deployment**: Local dev uses Flask dev server + console mail backend. Production uses Gunicorn behind Nginx.

This makes your entire financial history easy to backup, audit, inspect, or migrate.

## Requirements

**Core:**
- Python 3.11+
- GnuPG (`gpg`)
- `ledger` CLI (optional, for manual journal inspection)

**Production:**
- Nginx + Certbot (SSL)
- Gunicorn
- SMTP provider (SendGrid, Brevo, Mailgun, etc.)
- Dedicated system user with strict `instance/` permissions

See `deployment/deployment-checklist.md` for complete server setup.

## Installation

### Local Development (Recommended first step)

```bash
cd ~/Projects/stewardbooks

# 1. Setup (only once)
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
./build-css.sh

# 2. Run the app
./startsb
```

The `./startsb` script automatically rebuilds Tailwind CSS, activates the virtual environment, and runs Flask with:
- Debug mode
- **Auto-reload** (restarts on code changes)
- Detailed logging
- Fixed port **5051** (`http://127.0.0.1:5051`)

Magic links are printed to the terminal (no real SMTP needed in development).

The app will auto-create `instance/` files (database, GPG key, etc.) on first run.

### Production Deployment

See the full **Deployment Checklist**:

[`deployment/deployment-checklist.md`](deployment/deployment-checklist.md)

It includes ready-to-use files:
- `nginx.conf.example`
- `stewardbooks.service` (systemd + Gunicorn)
- `.env.example`

**Important**: Always use `SHOW_MAGIC_LINK=0`, real SMTP, `SESSION_COOKIE_SECURE=True`, and protect the `instance/` directory.

## Configuration

See `deployment/.env.example` and the deployment checklist. Key variables include `SECRET_KEY`, `PUBLIC_BASE_URL`, SMTP settings, and `SHOW_MAGIC_LINK`.

---

## Original Detailed Documentation

### Routes

| Route | Description |
|-------|-------------|
| `GET /` | Landing page |
| `GET /about` | About page |
| `GET/POST /login` | Request magic link |
| `GET/POST /register` | Request registration link |
| `GET /auth/verify/<token>` | Verify magic link |
| `GET /dashboard` | Main dashboard with Kakeibo summary |
| `GET/POST /kakeibo` | Kakeibo monthly review and editing |
| `GET /accounts` | Account list and balances |
| `POST /accounts/add`, `POST /accounts/update` | Account management |
| `POST /transactions`, `GET/POST /transactions/<index>/edit` | Transaction CRUD |
| `GET/POST /budgets` | Budget management and report |
| `GET/POST /profile` | User profile |
| `GET /ledger/download` | Download decrypted journal |
| `POST /logout` | Sign out |

### Storage, Kakeibo Framework, Journal Format, Security Notes

(The full detailed explanation from the original README is preserved in the Git history and `deployment-checklist.md` references it. The core storage model uses SQLite for metadata and GPG-encrypted Ledger journals for all financial records. See the original version or run the app to explore.)

For the complete original documentation, see the first version of this README (pre-Nov 2025 updates) or ask the AI agent for specific sections.

**Repository**: This project is now being published to GitHub (see below).

**License**: Personal / MIT (feel free to fork for your own use).
