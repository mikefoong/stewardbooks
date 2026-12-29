import hashlib
import os
import re
import secrets
import smtplib
import sqlite3
import time
from email.message import EmailMessage
from functools import wraps

from datetime import date
from decimal import Decimal, ROUND_HALF_UP

from flask import (
    Flask,
    Response,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from ledger import (
    ACCOUNT_KINDS,
    KAKEIBO_CATEGORIES,
    KAKEIBO_ORDER,
    KAKEIBO_REFLECTION_FIELDS,
    LedgerError,
    LedgerStore,
    ValidationError,
    account_name,
    account_report,
    budget_report,
    build_account,
    build_kakeibo_month,
    build_transaction,
    current_month_key,
    default_paths,
    describe_transaction,
    ensure_gpg_key,
    evaluate_kakeibo,
    format_money,
    get_chart_data,
    kakeibo_group_from_account,
    month_label,
    normalize_account_edits,
    normalize_budgets,
    normalize_expense_category,
    normalize_kakeibo_category,
    parse_month_key,
    shift_month_key,
    summarize,
    transaction_to_form,
)

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
os.makedirs(INSTANCE_DIR, exist_ok=True)


def _secret_key() -> str:
    """Use SECRET_KEY from the environment, or a generated key kept in instance/."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    key_file = os.path.join(INSTANCE_DIR, "secret.key")
    if os.path.exists(key_file):
        with open(key_file, encoding="utf-8") as fh:
            return fh.read().strip()
    key = secrets.token_hex(32)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(key)
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=_secret_key(),
    DATABASE=os.environ.get("DATABASE", os.path.join(INSTANCE_DIR, "auth.db")),
    MAIL_TRANSPORT=os.environ.get("MAIL_TRANSPORT", "console"),  # "console" | "smtp"
    PUBLIC_BASE_URL=os.environ.get("PUBLIC_BASE_URL", ""),
    MAGIC_LINK_MAX_AGE=int(os.environ.get("MAGIC_LINK_MAX_AGE", "900")),  # seconds
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
# Only show the magic link on the confirmation page in local dev, never in production.
_default_show_link = "1" if app.config["MAIL_TRANSPORT"] == "console" else "0"
app.config["SHOW_MAGIC_LINK"] = os.environ.get("SHOW_MAGIC_LINK", _default_show_link) == "1"

# SMTP settings (used only when MAIL_TRANSPORT=smtp)
app.config.update(
    SMTP_HOST=os.environ.get("SMTP_HOST", "localhost"),
    SMTP_PORT=int(os.environ.get("SMTP_PORT", "587")),
    SMTP_USER=os.environ.get("SMTP_USER", ""),
    SMTP_PASSWORD=os.environ.get("SMTP_PASSWORD", ""),
    SMTP_STARTTLS=os.environ.get("SMTP_STARTTLS", "1") == "1",
    SMTP_USE_SSL=os.environ.get("SMTP_USE_SSL", "0") == "1",
    MAIL_FROM=os.environ.get("MAIL_FROM", "StewardBooks <no-reply@localhost>"),
)

# Encrypted Ledger journal storage
_ledger_paths = default_paths(INSTANCE_DIR)
app.config.update(
    LEDGER_DIR=_ledger_paths["ledger_dir"],
    GPG_KEY_FILE=_ledger_paths["gpg_key_file"],
    GPG_HOME=_ledger_paths["gpg_home"],
)
ensure_gpg_key(app.config["GPG_KEY_FILE"])

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Profile fields shown on /profile: (field name, label, maximum length).
_PROFILE_FIELD_SPEC = (
    ("full_name", "Full name", 120),
    ("phone", "Phone", 40),
    ("address_line1", "Address line 1", 160),
    ("address_line2", "Address line 2", 160),
    ("city", "City", 100),
    ("state", "State / region", 100),
    ("postal_code", "Postal code", 32),
    ("country", "Country", 80),
)
PROFILE_FIELD_ORDER = tuple(name for name, _label, _limit in _PROFILE_FIELD_SPEC)
PROFILE_FIELD_LIMITS = {name: limit for name, _label, limit in _PROFILE_FIELD_SPEC}
_PROFILE_FIELD_LABELS = {name: label for name, label, _limit in _PROFILE_FIELD_SPEC}


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    db = sqlite3.connect(app.config["DATABASE"])
    with db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS profiles (
                user_id INTEGER PRIMARY KEY,
                full_name TEXT NOT NULL DEFAULT '',
                phone TEXT NOT NULL DEFAULT '',
                address_line1 TEXT NOT NULL DEFAULT '',
                address_line2 TEXT NOT NULL DEFAULT '',
                city TEXT NOT NULL DEFAULT '',
                state TEXT NOT NULL DEFAULT '',
                postal_code TEXT NOT NULL DEFAULT '',
                country TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS magic_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL COLLATE NOCASE,
                purpose TEXT NOT NULL CHECK (purpose IN ('login', 'register')),
                token_hash TEXT NOT NULL UNIQUE,
                expires_at REAL NOT NULL,
                used_at REAL
            );
            CREATE INDEX IF NOT EXISTS idx_magic_links_email ON magic_links (email);
            """
        )
    db.close()


# --------------------------------------------------------------------------
# Auth helpers
# --------------------------------------------------------------------------


def normalize_email(raw: str) -> str:
    return raw.strip().lower()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def build_magic_link(token: str, next_url: str = "") -> str:
    params = {"token": token}
    if next_url:
        params["next"] = next_url
    base = current_app.config.get("PUBLIC_BASE_URL", "").strip()
    if base:
        path = url_for("verify_magic_link", **params)
        return base.rstrip("/") + path
    return url_for("verify_magic_link", _external=True, **params)


def send_magic_link(email: str, magic_url: str) -> None:
    """Deliver the magic link. Console transport logs it; smtp transport mails it."""
    transport = current_app.config["MAIL_TRANSPORT"]
    if transport == "console":
        # Print to stdout so the link is visible under `flask run` even with debug off.
        print(f"[magic-link] {email} -> {magic_url}", flush=True)
        return
    if transport != "smtp":
        raise RuntimeError(f"Unknown MAIL_TRANSPORT: {transport!r}")

    ttl_minutes = current_app.config["MAGIC_LINK_MAX_AGE"] // 60
    msg = EmailMessage()
    msg["Subject"] = "Your sign-in link for StewardBooks"
    msg["From"] = current_app.config["MAIL_FROM"]
    msg["To"] = email
    msg.set_content(
        "Hello,\n\n"
        f"Use this link to sign in to StewardBooks (valid for {ttl_minutes} minutes, single use):\n\n"
        f"{magic_url}\n\n"
        "If you didn't request this, you can safely ignore this email.\n"
    )

    host = current_app.config["SMTP_HOST"]
    port = current_app.config["SMTP_PORT"]
    user = current_app.config["SMTP_USER"]
    password = current_app.config["SMTP_PASSWORD"]

    if current_app.config["SMTP_USE_SSL"]:
        server = smtplib.SMTP_SSL(host, port, timeout=10)
    else:
        server = smtplib.SMTP(host, port, timeout=10)
        server.ehlo()
        if current_app.config["SMTP_STARTTLS"]:
            server.starttls()
            server.ehlo()
    try:
        if user:
            server.login(user, password)
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except Exception:
            server.close()


def issue_magic_link(email: str, purpose: str, next_url: str = "") -> tuple[str, str]:
    """Create a single-use token, store its hash, and return (token, magic_url)."""
    db = get_db()
    now = time.time()
    token = secrets.token_urlsafe(32)
    # Invalidate older unused links for this email + purpose, and prune expired rows.
    db.execute(
        "UPDATE magic_links SET used_at = ? WHERE email = ? AND purpose = ? AND used_at IS NULL",
        (now, email, purpose),
    )
    db.execute("DELETE FROM magic_links WHERE expires_at < ?", (now,))
    db.execute(
        "INSERT INTO magic_links (email, purpose, token_hash, expires_at) VALUES (?, ?, ?, ?)",
        (email, purpose, hash_token(token), now + current_app.config["MAGIC_LINK_MAX_AGE"]),
    )
    db.commit()
    return token, build_magic_link(token, next_url)


def csrf_token() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(24)
        session["_csrf"] = token
    return token


def check_csrf() -> None:
    expected = session.get("_csrf", "")
    sent = request.form.get("csrf_token", "")
    if not expected or not sent or not secrets.compare_digest(sent, expected):
        abort(400, description="Invalid or missing CSRF token.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def safe_next(target: str) -> str:
    """Only allow local absolute paths to prevent open redirects."""
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("dashboard")


app.jinja_env.globals["csrf_token"] = csrf_token


def current_user_row():
    uid = session.get("user_id")
    if not uid:
        return None
    user = (
        get_db()
        .execute("SELECT id, email, created_at FROM users WHERE id = ?", (uid,))
        .fetchone()
    )
    if user is None:
        session.pop("user_id", None)
    return user


def get_ledger_store(user) -> LedgerStore:
    return LedgerStore(
        current_app.config["LEDGER_DIR"],
        user["email"],
        current_app.config["GPG_KEY_FILE"],
        current_app.config["GPG_HOME"],
    )


@app.context_processor
def inject_current_user():
    return {"current_user": current_user_row()}


# --------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------


@app.route("/")
def home():
    return render_template("index.html", features=_features())


def _features():
    return [
        {
            "title": "Kakeibo method",
            "description": "Mindful household finance from Hani Motoko's 1904 method.",
            "body": "Plan each month, log every expense into Needs, Wants, Culture, or Unexpected, and close with four reflection questions.",
        },
        {
            "title": "Private ledger",
            "body": "Transactions are stored in a Ledger file, hashed and GPG-encrypted.",
        },
        {
            "title": "Tailwind CSS",
            "body": "Utility-first styling compiled to a local stylesheet.",
        },
    ]


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    return _auth_page("login")


@app.route("/register", methods=["GET", "POST"])
def register():
    return _auth_page("register")


def _auth_page(mode: str):
    if request.method == "GET" and session.get("user_id"):
        return redirect(url_for("dashboard"))

    context = {
        "mode": mode,
        "sent": False,
        "email": "",
        "dev_link": "",
        "error": "",
        "next": request.args.get("next", ""),
    }
    if request.method != "POST":
        return render_template("login.html", **context)

    check_csrf()
    email = normalize_email(request.form.get("email", ""))
    next_url = request.form.get("next", "")
    context["email"] = email
    context["next"] = next_url

    if not EMAIL_RE.match(email):
        context["error"] = "Please enter a valid email address."
        return render_template("login.html", **context), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()

    if mode == "register" and existing:
        context["error"] = "An account with that email already exists."
        return render_template("login.html", **context), 409
    if mode == "login" and not existing:
        context["error"] = "No account found for that email. Create one first."
        return render_template("login.html", **context), 404

    try:
        _token, magic_url = issue_magic_link(email, mode, next_url)
        send_magic_link(email, magic_url)
    except Exception:
        current_app.logger.exception("Failed to send magic link to %s", email)
        context["error"] = "We couldn't send the sign-in email. Please try again shortly."
        return render_template("login.html", **context), 502

    context["sent"] = True
    if app.config["MAIL_TRANSPORT"] == "console" and app.config["SHOW_MAGIC_LINK"]:
        context["dev_link"] = magic_url
    return render_template("login.html", **context)


@app.get("/auth/verify/<token>")
def verify_magic_link(token: str):
    db = get_db()
    now = time.time()
    row = db.execute(
        "SELECT * FROM magic_links WHERE token_hash = ?", (hash_token(token),)
    ).fetchone()

    def fail(title: str, message: str, status: int = 400):
        return render_template("auth_message.html", title=title, message=message), status

    if row is None:
        return fail("Invalid link", "This sign-in link isn't valid. Request a new one to continue.")

    if row["used_at"] is not None:
        return fail("Link already used", "This sign-in link has already been used. Request a new one.")

    if row["expires_at"] < now:
        return fail("Link expired", "This sign-in link has expired. Request a new one.")

    email = row["email"]
    purpose = row["purpose"]
    user = db.execute("SELECT id, email, created_at FROM users WHERE email = ?", (email,)).fetchone()

    if purpose == "register" and user is None:
        db.execute(
            "INSERT INTO users (email, created_at) VALUES (?, datetime('now'))", (email,)
        )
        user = db.execute(
            "SELECT id, email, created_at FROM users WHERE email = ?", (email,)
        ).fetchone()
    elif purpose == "login" and user is None:
        db.execute("UPDATE magic_links SET used_at = ? WHERE id = ?", (now, row["id"]))
        db.commit()
        return fail("No account found", "This link was issued for an account that no longer exists.")

    # Single use: consume this token and invalidate any other unused ones for this email.
    db.execute(
        "UPDATE magic_links SET used_at = ? WHERE email = ? AND used_at IS NULL",
        (now, email),
    )
    db.commit()

    session.clear()
    session["user_id"] = user["id"]
    return redirect(safe_next(request.args.get("next", "")))


def _empty_form() -> dict:
    return {
        "kind": "expense",
        "date": date.today().isoformat(),
        "description": "",
        "amount": "",
        "account": "",
        "category": "",
        "to_account": "",
        "kakeibo_category": "",
    }


def _prepare_account_report(transactions, accounts: dict) -> dict:
    report = account_report(transactions, accounts)
    rows = []
    for row in report["accounts"]:
        rows.append(
            {
                **row,
                "opening_display": format_money(row["opening"]),
                "activity_display": format_money(row["activity"]),
                "balance_display": format_money(row["balance"]),
            }
        )
    return {
        "accounts": rows,
        "total": report["total"],
        "total_display": format_money(report["total"]),
        "has_accounts": report["has_accounts"],
    }


def _empty_account_form() -> dict:
    return {
        "name": "",
        "kind": "bank",
        "opening": "0.00",
        "opening_date": date.today().isoformat(),
    }


def _account_rows_from_form() -> list[dict]:
    paths = request.form.getlist("account")
    names = request.form.getlist("name")
    kinds = request.form.getlist("kind")
    openings = request.form.getlist("opening")
    dates = request.form.getlist("opening_date")
    count = max(len(paths), len(names), len(kinds), len(openings), len(dates))
    return [
        {
            "account": paths[i] if i < len(paths) else "",
            "name": names[i] if i < len(names) else "",
            "kind": kinds[i] if i < len(kinds) else "",
            "opening": openings[i] if i < len(openings) else "",
            "opening_date": dates[i] if i < len(dates) else "",
        }
        for i in range(count)
    ]


def _account_form_values() -> dict:
    values = _empty_account_form()
    for field in values:
        values[field] = request.form.get(field, values[field])
    return values


def _budget_month() -> tuple[str, str]:
    today = date.today()
    return today.strftime("%Y-%m"), today.strftime("%B %Y")


def _format_remaining(remaining) -> tuple[str, str]:
    """Return (money_text, phrase) for a remaining-vs-budget amount."""
    if remaining >= 0:
        return format_money(remaining), "remaining"
    return format_money(-remaining), "over budget"


def _prepare_budget_report(transactions, budgets: dict) -> dict:
    month_key, month_label = _budget_month()
    report = budget_report(transactions, budgets, month_key)
    rows = []
    for row in report["rows"]:
        remaining_money, remaining_phrase = _format_remaining(row["remaining"])
        rows.append(
            {
                **row,
                "budget_display": format_money(row["budget"]),
                "spent_display": format_money(row["spent"]),
                "remaining_display": remaining_money,
                "remaining_phrase": remaining_phrase,
                "footnote": f"{remaining_money} {remaining_phrase}",
            }
        )
    unbudgeted = [
        {**item, "spent_display": format_money(item["spent"])}
        for item in report["unbudgeted"]
    ]
    remaining_total_money, remaining_total_phrase = _format_remaining(report["remaining_total"])
    return {
        "month": report["month"],
        "month_label": month_label,
        "rows": rows,
        "unbudgeted": unbudgeted,
        "has_budgets": report["has_budgets"],
        "has_activity": report["has_activity"],
        "budget_total_display": format_money(report["budget_total"]),
        "budgeted_spent_display": format_money(report["budgeted_spent"]),
        "remaining_total_display": remaining_total_money,
        "remaining_total_phrase": remaining_total_phrase,
        "unbudgeted_spent_display": format_money(report["unbudgeted_spent"]),
        "total_spent_display": format_money(report["total_spent"]),
        "unbudgeted_count": len(unbudgeted),
    }


def _whole_percent(value: Decimal) -> str:
    return f"{value.quantize(Decimal('1'), rounding=ROUND_HALF_UP)}%"


def _prepare_kakeibo_report(transactions, accounts, kakeibo_records, month_key: str) -> dict:
    report = evaluate_kakeibo(transactions, accounts, kakeibo_records, month_key)
    groups = []
    for group in report["groups"]:
        pct = group["pct_of_spending"]
        groups.append(
            {
                **group,
                "spent_display": format_money(group["spent"]),
                "pct_display": _whole_percent(pct),
                "pct_value": f"{pct.quantize(Decimal('1'), rounding=ROUND_HALF_UP)}",
                "width": f"{group['width']:.1f}",
                "subcategories": [
                    {**sub, "spent_display": format_money(sub["spent"])}
                    for sub in group["subcategories"]
                ],
            }
        )

    plan = report["plan"]
    remaining = report["remaining_allowance"]
    progress = min(Decimal("100"), max(Decimal("0"), report["savings_progress"]))
    return {
        **report,
        "groups": groups,
        "plan": {
            **plan,
            "total_monthly_income_display": format_money(plan["total_monthly_income"]),
            "fixed_expenses_display": format_money(plan["fixed_expenses"]),
            "savings_goal_display": format_money(plan["savings_goal"]),
            "disposable_allowance_display": format_money(plan["disposable_allowance"]),
        },
        "actual_income_display": format_money(report["actual_income"]),
        "total_spending_display": format_money(report["total_spending"]),
        "fixed_detected_display": format_money(report["fixed_detected"]),
        "remaining_allowance_display": format_money(remaining),
        "remaining_is_negative": remaining < 0,
        "savings_after_spending_display": format_money(report["savings_after_spending"]),
        "savings_gap_display": format_money(report["savings_gap"]),
        "savings_progress_display": _whole_percent(progress),
        "savings_progress_width": f"{progress:.1f}",
        "unclassified_total_display": format_money(report["unclassified_total"]),
        "unclassified": [
            {**item, "spent_display": format_money(item["spent"])}
            for item in report["unclassified"]
        ],
        "plan_source_label": "Saved plan" if plan["source"] == "saved" else "Evaluated from transactions",
        "prev_month_label": month_label(report["prev_month"]),
        "next_month_label": month_label(report["next_month"]),
    }


def _render_dashboard(form_values: dict | None = None, error: str = "", status: int = 200, template: str = "dashboard.html"):
    """Render dashboard or insights page with shared context."""
    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    store = get_ledger_store(user)

    transactions = []
    budgets = {}
    accounts = {}
    kakeibo_records = {}
    ledger_error = ""
    try:
        transactions, budgets, accounts, kakeibo_records = store.load_full_state()
    except LedgerError as exc:
        current_app.logger.exception("Ledger load failed for %s", user["email"])
        ledger_error = str(exc)

    accounts_summary = _prepare_account_report(transactions, accounts)
    summary = summarize(transactions, accounts)
    kakeibo_report = _prepare_kakeibo_report(
        transactions, accounts, kakeibo_records, current_month_key()
    )
    items = []
    total_transactions = len(transactions)
    for offset, tx in enumerate(reversed(transactions)):
        item = describe_transaction(tx)
        item["index"] = total_transactions - 1 - offset
        items.append(item)
    form = dict(_empty_form())
    if form_values is not None:
        for key in form:
            if form_values.get(key) is not None:
                form[key] = form_values.get(key)
    elif accounts_summary["accounts"]:
        form["account"] = accounts_summary["accounts"][0]["account"]
        if len(accounts_summary["accounts"]) > 1:
            form["to_account"] = accounts_summary["accounts"][1]["account"]

    return (
        render_template(
            template,
            summary={
                "balance": format_money(summary["balance"]),
                "income": format_money(summary["income"]),
                "expenses": format_money(summary["expenses"]),
                "net": format_money(summary["net"]),
                "count": summary["count"],
            },
            transactions=items,
            form=form,
            error=error,
            ledger_error=ledger_error,
            account_report=accounts_summary,
            budget_report=_prepare_budget_report(transactions, budgets),
            kakeibo_report=kakeibo_report,
            kakeibo_categories=KAKEIBO_CATEGORIES,
            chart_data=get_chart_data(transactions, kakeibo_report, budgets),
        ),
        status,
    )


@app.get("/dashboard")
@login_required
def dashboard():
    return _render_dashboard()


@app.get("/insights")
@login_required
def insights():
    """Dedicated page for financial charts, trends, and Sankey money flow visualization."""
    return _render_dashboard(template="insights.html")


def _render_accounts(
    add_values: dict | None = None,
    rows: list[dict] | None = None,
    error: str = "",
    status: int = 200,
):
    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    store = get_ledger_store(user)

    transactions = []
    accounts = {}
    ledger_error = ""
    try:
        transactions, _budgets, accounts = store.load_with_accounts()
    except LedgerError as exc:
        current_app.logger.exception("Ledger load failed for %s", user["email"])
        ledger_error = str(exc)

    report = _prepare_account_report(transactions, accounts)
    balances = {row["account"]: row for row in report["accounts"]}
    if rows is None:
        rows = [
            {
                "account": row["account"],
                "name": account_name(row["account"]),
                "kind": row["kind"],
                "opening": f"{row['opening']:.2f}",
                "opening_date": row["opening_date"] or date.today().isoformat(),
                "balance_display": row["balance_display"],
                "balance_negative": row["negative"],
            }
            for row in report["accounts"]
        ]
    else:
        rows = [
            {
                **row,
                "name": row.get("name") or account_name(row.get("account", "")),
                "balance_display": balances.get(row.get("account", ""), {}).get("balance_display", "—"),
                "balance_negative": balances.get(row.get("account", ""), {}).get("negative", False),
            }
            for row in rows
        ]

    return (
        render_template(
            "accounts.html",
            add_values=add_values if add_values is not None else _empty_account_form(),
            rows=rows,
            report=report,
            account_kinds=ACCOUNT_KINDS,
            error=error,
            ledger_error=ledger_error,
        ),
        status,
    )


@app.get("/accounts")
@login_required
def accounts():
    return _render_accounts()


@app.post("/accounts/add")
@login_required
def add_account():
    check_csrf()
    form_values = _account_form_values()
    try:
        account = build_account(
            name=form_values["name"],
            kind=form_values["kind"],
            opening=form_values["opening"],
            opening_date=form_values["opening_date"],
        )
    except ValidationError as exc:
        return _render_accounts(add_values=form_values, error=str(exc), status=400)

    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    store = get_ledger_store(user)
    try:
        _transactions, _budgets, accounts_data = store.load_with_accounts()
        if account.account in accounts_data:
            return _render_accounts(
                add_values=form_values,
                error="An account with that name and type already exists. Edit its opening balance below.",
                status=400,
            )
        accounts_data[account.account] = account
        store.set_accounts(accounts_data)
    except LedgerError:
        current_app.logger.exception("Failed to save account for %s", user["email"])
        return _render_accounts(
            add_values=form_values,
            error="Your account couldn't be saved to the encrypted ledger. Please try again.",
            status=500,
        )

    flash("Account added to your encrypted ledger.", "success")
    return redirect(url_for("accounts"))


@app.post("/accounts/update")
@login_required
def update_accounts():
    check_csrf()
    rows = _account_rows_from_form()

    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    store = get_ledger_store(user)
    try:
        transactions, _budgets, existing_accounts = store.load_with_accounts()
    except LedgerError:
        current_app.logger.exception("Ledger load failed for %s", user["email"])
        return _render_accounts(
            rows=rows,
            error="Your account settings couldn't be loaded from the encrypted ledger. Please try again.",
            status=500,
        )

    known_kinds = {
        row["account"]: row["kind"]
        for row in _prepare_account_report(transactions, existing_accounts)["accounts"]
    }
    try:
        accounts_data, renames = normalize_account_edits(rows, known_kinds)
    except ValidationError as exc:
        return _render_accounts(rows=rows, error=str(exc), status=400)

    try:
        store.apply_account_edits(accounts_data, renames)
    except LedgerError:
        current_app.logger.exception("Failed to save accounts for %s", user["email"])
        return _render_accounts(
            rows=rows,
            error="Your account settings couldn't be saved to the encrypted ledger. Please try again.",
            status=500,
        )

    if renames:
        flash("Account settings saved. Renamed accounts were updated in your transactions.", "success")
    else:
        flash("Account settings saved to your encrypted ledger.", "success")
    return redirect(url_for("accounts"))


def _budget_rows_from_form() -> list[dict]:
    categories = request.form.getlist("category")
    amounts = request.form.getlist("amount")
    count = max(len(categories), len(amounts))
    return [
        {
            "category": categories[i] if i < len(categories) else "",
            "amount": amounts[i] if i < len(amounts) else "",
        }
        for i in range(count)
    ]


def _render_budgets(rows: list[dict] | None = None, error: str = "", status: int = 200):
    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    store = get_ledger_store(user)

    transactions = []
    budgets = {}
    ledger_error = ""
    try:
        transactions, budgets = store.load_with_budgets()
    except LedgerError as exc:
        current_app.logger.exception("Ledger load failed for %s", user["email"])
        ledger_error = str(exc)

    if rows is None:
        rows = [
            {"category": account, "amount": f"{amount:.2f}"}
            for account, amount in sorted(budgets.items())
        ] or [{"category": "", "amount": ""}]

    return (
        render_template(
            "budgets.html",
            rows=rows,
            report=_prepare_budget_report(transactions, budgets),
            error=error,
            ledger_error=ledger_error,
        ),
        status,
    )


@app.route("/budgets", methods=["GET", "POST"])
@login_required
def budgets():
    if request.method == "GET":
        return _render_budgets()

    check_csrf()
    rows = _budget_rows_from_form()
    try:
        budgets_data = normalize_budgets(
            [(row["category"], row["amount"]) for row in rows]
        )
    except ValidationError as exc:
        return _render_budgets(rows, error=str(exc), status=400)

    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    store = get_ledger_store(user)
    try:
        store.set_budgets(budgets_data)
    except LedgerError:
        current_app.logger.exception("Failed to save budgets for %s", user["email"])
        return _render_budgets(
            rows,
            error="Your budgets couldn't be saved to the encrypted ledger. Please try again.",
            status=500,
        )

    if budgets_data:
        flash("Monthly budgets saved to your encrypted ledger.", "success")
    else:
        flash("Budgets cleared.", "success")
    return redirect(url_for("budgets"))


def _empty_profile() -> dict:
    return {field: "" for field in PROFILE_FIELD_ORDER}


def _load_profile(user_id: int) -> tuple[dict, str]:
    """Return (profile fields, updated_at) for a user; blanks if none saved yet."""
    profile = _empty_profile()
    row = (
        get_db()
        .execute(
            f"SELECT {', '.join(PROFILE_FIELD_ORDER)}, updated_at FROM profiles WHERE user_id = ?",
            (user_id,),
        )
        .fetchone()
    )
    if row is None:
        return profile, ""
    for field in PROFILE_FIELD_ORDER:
        profile[field] = row[field] or ""
    return profile, row["updated_at"] or ""


def _clean_profile_form() -> tuple[dict, str]:
    """Trim/collapse whitespace and validate profile fields.

    Returns (cleaned values for every field, first error message or "").
    """
    values: dict[str, str] = {}
    error = ""
    for field in PROFILE_FIELD_ORDER:
        cleaned = " ".join(request.form.get(field, "").split())
        values[field] = cleaned
        if error:
            continue
        label = _PROFILE_FIELD_LABELS[field]
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            error = f"{label} contains characters that aren't allowed."
        elif len(cleaned) > PROFILE_FIELD_LIMITS[field]:
            error = f"{label} must be {PROFILE_FIELD_LIMITS[field]} characters or fewer."
    return values, error


def _render_profile(values: dict | None = None, error: str = "", status: int = 200):
    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    updated_at = ""
    if values is None:
        values, updated_at = _load_profile(user["id"])
    else:
        _, updated_at = _load_profile(user["id"])

    return (
        render_template(
            "profile.html",
            user=user,
            profile=values,
            profile_limits=PROFILE_FIELD_LIMITS,
            member_since=(user["created_at"] or "")[:10],
            updated_at=updated_at,
            error=error,
        ),
        status,
    )


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "GET":
        return _render_profile()

    check_csrf()
    values, error = _clean_profile_form()
    if error:
        return _render_profile(values, error=error, status=400)

    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))

    assignments = ", ".join(f"{field} = excluded.{field}" for field in PROFILE_FIELD_ORDER)
    columns = ", ".join(("user_id", *PROFILE_FIELD_ORDER, "updated_at"))
    placeholders = ", ".join(["?"] * (len(PROFILE_FIELD_ORDER) + 1))
    db = get_db()
    try:
        db.execute(
            f"INSERT INTO profiles ({columns}) VALUES ({placeholders}, datetime('now')) "
            f"ON CONFLICT(user_id) DO UPDATE SET {assignments}, updated_at = datetime('now')",
            (user["id"], *(values[field] for field in PROFILE_FIELD_ORDER)),
        )
        db.commit()
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception("Failed to save profile for %s", user["email"])
        return _render_profile(
            values,
            error="Your profile couldn't be saved. Please try again.",
            status=500,
        )

    flash("Profile saved.", "success")
    return redirect(url_for("profile"))


@app.route("/transactions/<int:index>/edit", methods=["GET", "POST"])
@login_required
def edit_transaction(index: int):
    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))

    if request.method == "POST":
        check_csrf()

    store = get_ledger_store(user)
    try:
        transactions, _budgets, accounts = store.load_with_accounts()
    except LedgerError:
        current_app.logger.exception("Ledger load failed for %s", user["email"])
        flash("The ledger couldn't be decrypted or its integrity check failed.", "error")
        return redirect(url_for("dashboard"))

    if index < 0 or index >= len(transactions):
        abort(404)

    original = transactions[index]
    form = transaction_to_form(original)
    error = ""
    status = 200

    if request.method == "POST":
        form = {
            field: request.form.get(field, "")
            for field in ("kind", "date", "description", "amount", "account", "category", "to_account", "kakeibo_category")
        }
        try:
            updated = build_transaction(
                kind=form["kind"],
                date_str=form["date"],
                description=form["description"],
                amount=form["amount"],
                account=form["account"],
                category=form["category"],
                to_account=form["to_account"],
                kakeibo_category=form["kakeibo_category"],
            )
        except ValidationError as exc:
            error = str(exc)
            status = 400
        else:
            try:
                store.update_transaction(index, updated)
            except LedgerError:
                current_app.logger.exception("Failed to update transaction for %s", user["email"])
                error = "Your transaction couldn't be saved to the encrypted ledger. Please try again."
                status = 500
            else:
                flash("Transaction updated in your encrypted ledger.", "success")
                return redirect(url_for("dashboard"))

    return (
        render_template(
            "edit_transaction.html",
            form=form,
            index=index,
            error=error,
            account_report=_prepare_account_report(transactions, accounts),
            original=describe_transaction(original),
            original_date=original.date,
            original_description=original.description,
            kakeibo_categories=KAKEIBO_CATEGORIES,
        ),
        status,
    )


@app.post("/transactions")
@login_required
def add_transaction():
    check_csrf()
    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    try:
        transaction = build_transaction(
            kind=request.form.get("kind", ""),
            date_str=request.form.get("date", ""),
            description=request.form.get("description", ""),
            amount=request.form.get("amount", ""),
            account=request.form.get("account", ""),
            category=request.form.get("category", ""),
            to_account=request.form.get("to_account", ""),
            kakeibo_category=request.form.get("kakeibo_category", ""),
        )
    except ValidationError as exc:
        return _render_dashboard(request.form, error=str(exc), status=400)

    store = get_ledger_store(user)
    try:
        store.append(transaction)
    except LedgerError:
        current_app.logger.exception("Failed to save ledger for %s", user["email"])
        return _render_dashboard(
            request.form,
            error="Your transaction couldn't be saved to the encrypted ledger. Please try again.",
            status=500,
        )

    flash("Transaction saved to your encrypted ledger.", "success")
    return redirect(url_for("dashboard"))


KAKEIBO_FORM_FIELDS = (
    "total_monthly_income",
    "fixed_expenses",
    "savings_goal",
    "reflection_q1",
    "reflection_q2",
    "reflection_q3",
    "reflection_q4",
)


def _kakeibo_form_from_request() -> dict:
    return {field: request.form.get(field, "") for field in KAKEIBO_FORM_FIELDS}


def _posted_kakeibo_transaction_values() -> tuple[dict[int, str], dict[int, str]]:
    """Read any inline transaction reclassifications posted with the review."""
    groups: dict[int, str] = {}
    subs: dict[int, str] = {}
    group_prefix, sub_prefix = "tx_group_", "tx_sub_"
    for key, value in request.form.items():
        if key.startswith(group_prefix):
            raw_index = key[len(group_prefix):]
            if raw_index.isdigit():
                groups[int(raw_index)] = value.strip()
        elif key.startswith(sub_prefix):
            raw_index = key[len(sub_prefix):]
            if raw_index.isdigit():
                subs[int(raw_index)] = value.strip()
    return groups, subs


def _kakeibo_transaction_rows(
    transactions,
    month_key: str,
    posted_groups: dict | None = None,
    posted_subs: dict | None = None,
) -> list[dict]:
    posted_groups = posted_groups or {}
    posted_subs = posted_subs or {}
    rows = []
    total = len(transactions)
    kind_labels = {"expense": "Expense", "income": "Income", "transfer": "Transfer"}
    for offset, tx in enumerate(reversed(transactions)):
        if not tx.date.startswith(month_key + "-"):
            continue
        index = total - 1 - offset
        item = describe_transaction(tx)
        form = transaction_to_form(tx)
        is_expense = item["kind"] == "expense"
        rows.append(
            {
                "index": index,
                "transaction_date": tx.date,
                "transaction_amount": abs(item["signed_amount"]) if item["kind"] != "transfer" else Decimal("0.00"),
                "date": tx.date,
                "description": tx.description,
                "kind": item["kind"],
                "kind_label": kind_labels.get(item["kind"], "Transaction"),
                "detail": item["detail"],
                "amount_display": item["amount_display"],
                "amount_class": item["amount_class"],
                "is_expense": is_expense,
                "kakeibo_category": posted_groups.get(
                    index, form.get("kakeibo_category", "") if is_expense else ""
                ),
                "subcategory": posted_subs.get(
                    index, form.get("category", "") if is_expense else ""
                ),
            }
        )
    return rows


def _render_kakeibo(
    month_key: str,
    form_values: dict | None = None,
    tx_rows: list[dict] | None = None,
    error: str = "",
    status: int = 200,
):
    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    store = get_ledger_store(user)

    transactions = []
    accounts = {}
    kakeibo_records = {}
    ledger_error = ""
    try:
        transactions, _budgets, accounts, kakeibo_records = store.load_full_state()
    except LedgerError as exc:
        current_app.logger.exception("Ledger load failed for %s", user["email"])
        ledger_error = str(exc)

    report = _prepare_kakeibo_report(transactions, accounts, kakeibo_records, month_key)
    if form_values is None:
        form_values = {
            "total_monthly_income": f"{report['plan']['total_monthly_income']:.2f}",
            "fixed_expenses": f"{report['plan']['fixed_expenses']:.2f}",
            "savings_goal": f"{report['plan']['savings_goal']:.2f}",
            **report["draft_reflections"],
        }
    if tx_rows is None:
        posted_groups, posted_subs = (
            _posted_kakeibo_transaction_values() if request.method == "POST" else ({}, {})
        )
        tx_rows = _kakeibo_transaction_rows(
            transactions, month_key, posted_groups, posted_subs
        )

    months = {current_month_key(), month_key}
    months.update(tx.date[:7] for tx in transactions if len(tx.date) >= 7)
    months.update(kakeibo_records)
    available_months = [
        {"key": month, "label": month_label(month)}
        for month in sorted(months, reverse=True)
    ]

    return (
        render_template(
            "kakeibo.html",
            report=report,
            month=month_key,
            form=form_values,
            tx_rows=tx_rows,
            available_months=available_months,
            kakeibo_categories=KAKEIBO_CATEGORIES,
            error=error,
            ledger_error=ledger_error,
        ),
        status,
    )


@app.route("/kakeibo", methods=["GET", "POST"])
@login_required
def kakeibo():
    if request.method == "GET":
        raw_month = request.args.get("month", "") or current_month_key()
        try:
            month_key = parse_month_key(raw_month)
        except ValidationError as exc:
            return _render_kakeibo(current_month_key(), error=str(exc), status=400)
        return _render_kakeibo(month_key)

    check_csrf()
    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    form_values = _kakeibo_form_from_request()
    try:
        month_key = parse_month_key(request.form.get("month", ""))
    except ValidationError as exc:
        return _render_kakeibo(current_month_key(), form_values=form_values, error=str(exc), status=400)

    try:
        record = build_kakeibo_month(month=month_key, **form_values)
    except ValidationError as exc:
        return _render_kakeibo(month_key, form_values=form_values, error=str(exc), status=400)

    store = get_ledger_store(user)
    try:
        transactions, _budgets, _accounts, _kakeibo = store.load_full_state()
    except LedgerError:
        current_app.logger.exception("Ledger load failed for %s", user["email"])
        return _render_kakeibo(
            month_key,
            form_values=form_values,
            error="Your Kakeibo review couldn't be loaded from the encrypted ledger. Please try again.",
            status=500,
        )

    updates = {}
    posted_groups, posted_subs = _posted_kakeibo_transaction_values()
    try:
        for index, tx in enumerate(transactions):
            if not tx.date.startswith(month_key + "-"):
                continue
            item = describe_transaction(tx)
            if item["kind"] != "expense":
                continue
            group_field = f"tx_group_{index}"
            sub_field = f"tx_sub_{index}"
            if group_field not in request.form and sub_field not in request.form:
                continue
            posted_group_raw = request.form.get(group_field, "").strip()
            posted_sub = request.form.get(sub_field, "").strip()
            posted_groups[index] = posted_group_raw
            posted_subs[index] = posted_sub

            existing_form = transaction_to_form(tx)
            existing_account = next(
                (p.account for p in tx.postings if p.account.startswith("Expenses:")), ""
            )
            if not existing_account or not posted_group_raw:
                continue  # leave unclassified/legacy entries untouched
            new_group = normalize_kakeibo_category(posted_group_raw)
            new_account, _group = normalize_expense_category(posted_sub, new_group)
            existing_group = kakeibo_group_from_account(existing_account)
            if new_account == existing_account and new_group == existing_group:
                continue
            updates[index] = build_transaction(
                kind="expense",
                date_str=tx.date,
                description=tx.description,
                amount=existing_form["amount"],
                account=existing_form["account"],
                category=posted_sub,
                kakeibo_category=new_group,
            )
    except ValidationError as exc:
        tx_rows = _kakeibo_transaction_rows(transactions, month_key, posted_groups, posted_subs)
        return _render_kakeibo(month_key, form_values=form_values, tx_rows=tx_rows, error=str(exc), status=400)

    try:
        store.save_kakeibo_month(record, updates)
    except LedgerError:
        current_app.logger.exception("Failed to save Kakeibo review for %s", user["email"])
        return _render_kakeibo(
            month_key,
            form_values=form_values,
            error="Your Kakeibo review couldn't be saved to the encrypted ledger. Please try again.",
            status=500,
        )

    if updates:
        noun = "transaction" if len(updates) == 1 else "transactions"
        flash(
            f"Kakeibo review for {month_label(month_key)} saved. {len(updates)} {noun} reclassified.",
            "success",
        )
    else:
        flash(f"Kakeibo review for {month_label(month_key)} saved to your encrypted ledger.", "success")
    return redirect(url_for("kakeibo", month=month_key))


@app.get("/ledger/download")
@login_required
def download_ledger():
    user = current_user_row()
    if user is None:
        return redirect(url_for("login"))
    store = get_ledger_store(user)
    try:
        text = store.export_text()
    except LedgerError:
        current_app.logger.exception("Ledger export failed for %s", user["email"])
        flash("The ledger couldn't be decrypted or its integrity check failed.", "error")
        return redirect(url_for("dashboard"))
    return Response(
        text,
        mimetype="text/plain",
        headers={"Content-Disposition": 'attachment; filename="journal.ledger"'},
    )


@app.post("/logout")
def logout():
    check_csrf()
    session.clear()
    return redirect(url_for("home"))


init_db()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
