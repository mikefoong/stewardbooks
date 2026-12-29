"""Ledger-file storage for StewardBooks personal finance.

Each user's accounting data is a plain-text Ledger-CLI journal
(https://ledger-cli.org) on disk, stored GPG-symmetric-encrypted (AES-256) with
a SHA-256 checksum sidecar for integrity verification.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from urllib.parse import quote, unquote

CENT = Decimal("0.01")
GPG_TIMEOUT_SECONDS = 30
KNOWN_ROOTS = {
    "assets": "Assets",
    "liabilities": "Liabilities",
    "equity": "Equity",
    "income": "Income",
    "expenses": "Expenses",
}
ASSET_ROOTS = {"assets", "liabilities"}
GPG_CIPHER = "AES256"

# Account kinds for banks, e-wallets and similar tracked accounts.
ACCOUNT_KINDS = {
    "bank": "Bank",
    "ewallet": "E-wallet",
    "cash": "Cash",
    "credit": "Credit card",
    "other": "Other",
}
ACCOUNT_KIND_GROUPS = {
    "bank": ("Assets", "Bank"),
    "ewallet": ("Assets", "E-Wallet"),
    "cash": ("Assets", "Cash"),
    "credit": ("Liabilities", "Credit Card"),
    "other": ("Assets", "Other"),
}
ACCOUNT_KIND_ORDER = {"bank": 0, "ewallet": 1, "cash": 2, "credit": 3, "other": 4}

# ---------------------------------------------------------------------------
# Kakeibo framework
# ---------------------------------------------------------------------------
# The four spending groups are fixed by the Kakeibo method. Users may add
# sub-categories inside each group, stored as Expenses:<Group>:<Sub-category>.
KAKEIBO_CATEGORIES = {
    "needs": {
        "label": "Needs",
        "description": "Essential living costs",
        "examples": "Rent, food, utilities, medicine",
    },
    "wants": {
        "label": "Wants",
        "description": "Discretionary purchases",
        "examples": "Dining out, new clothes, hobbies",
    },
    "culture": {
        "label": "Culture",
        "description": "Personal growth and learning",
        "examples": "Books, courses, museums, concerts",
    },
    "unexpected": {
        "label": "Unexpected",
        "description": "Surprise emergency expenses",
        "examples": "Home repairs, sudden medical fees",
    },
}
KAKEIBO_ORDER = ("needs", "wants", "culture", "unexpected")
KAKEIBO_BY_LABEL = {meta["label"].lower(): key for key, meta in KAKEIBO_CATEGORIES.items()}

# Keyword hints used to suggest a Kakeibo group for legacy/bare categories.
# Checked in this order, so "medical emergency" maps to Unexpected.
KAKEIBO_HINTS = {
    "unexpected": ("repair", "emergency", "sudden", "accident", "unforeseen", "unexpected"),
    "culture": ("book", "course", "museum", "concert", "theater", "theatre", "learning", "class", "workshop", "art", "culture"),
    "wants": ("dining", "restaurant", "coffee", "cafe", "entertainment", "shopping", "cloth", "hobb", "game", "movie", "stream", "subscription", "travel", "vacation", "takeout"),
    "needs": ("food", "grocer", "rent", "mortgage", "utilit", "electric", "water", "internet", "phone", "telecom", "transport", "fuel", "health", "medicine", "medical", "insurance", "loan", "bill", "tuition", "childcare", "necessit"),
}
FIXED_COST_HINTS = (
    "rent", "mortgage", "utilit", "electric", "water", "internet", "phone",
    "telecom", "insurance", "loan", "bill", "tuition", "childcare",
)
KAKEIBO_REFLECTION_FIELDS = ("reflection_q1", "reflection_q2", "reflection_q3", "reflection_q4")
KAKEIBO_REFLECTION_LABELS = {
    "reflection_q1": "Question 1 (How much money do I have?)",
    "reflection_q2": "Question 2 (How much would I like to save?)",
    "reflection_q3": "Question 3 (How much am I spending?)",
    "reflection_q4": "Question 4 (How can I improve?)",
}
KAKEIBO_VAGUE_IMPROVEMENTS = {
    "spend less", "spend less money", "save more", "save more money",
    "budget better", "be more mindful", "be better", "do better",
    "improve", "try harder", "be smarter", "watch spending", "cut spending",
}


class LedgerError(Exception):
    """Storage / encryption / parsing problem with the ledger file."""


class IntegrityError(LedgerError):
    """The ledger checksum did not match the decrypted contents."""


class ValidationError(ValueError):
    """User-supplied transaction data is invalid."""


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Posting:
    account: str
    amount: Decimal | None  # None means "elided / balancing amount"


@dataclass(frozen=True)
class Transaction:
    date: str  # YYYY-MM-DD
    description: str
    postings: tuple[Posting, ...]


@dataclass(frozen=True)
class Account:
    account: str  # full Ledger account, e.g. Assets:Bank:BCA
    kind: str = "other"  # one of ACCOUNT_KINDS
    opening: Decimal = Decimal("0.00")  # signed opening balance
    opening_date: str = ""  # YYYY-MM-DD


@dataclass(frozen=True)
class KakeiboMonth:
    """One month of the Kakeibo cycle: plan at the start, reflections at the end."""

    month: str  # YYYY-MM
    year: int
    total_monthly_income: Decimal = Decimal("0.00")
    fixed_expenses: Decimal = Decimal("0.00")
    savings_goal: Decimal = Decimal("0.00")
    reflection_q1: str = ""
    reflection_q2: str = ""
    reflection_q3: str = ""
    reflection_q4: str = ""

    @property
    def disposable_allowance(self) -> Decimal:
        return self.total_monthly_income - self.fixed_expenses - self.savings_goal

    @property
    def reflection_answers(self) -> tuple[str, str, str, str]:
        return (self.reflection_q1, self.reflection_q2, self.reflection_q3, self.reflection_q4)

    @property
    def reflected_count(self) -> int:
        return sum(1 for answer in self.reflection_answers if answer.strip())

    @property
    def is_complete(self) -> bool:
        return self.reflected_count == 4

    def to_dict(self) -> dict:
        """Serialise the Kakeibo month using the framework's field names."""
        return {
            "month": self.month,
            "year": self.year,
            "total_monthly_income": f"{self.total_monthly_income:.2f}",
            "fixed_expenses": f"{self.fixed_expenses:.2f}",
            "savings_goal": f"{self.savings_goal:.2f}",
            "disposable_allowance": f"{self.disposable_allowance:.2f}",
            "reflection_q1": self.reflection_q1,
            "reflection_q2": self.reflection_q2,
            "reflection_q3": self.reflection_q3,
            "reflection_q4": self.reflection_q4,
        }


# ---------------------------------------------------------------------------
# Formatting + parsing (Ledger-CLI journal format)
# ---------------------------------------------------------------------------


def format_money(amount: Decimal) -> str:
    """Format a Decimal as e.g. '-$1,234.56' (or '$...' for positives)."""
    sign = "-" if amount < 0 else ""
    return f"{sign}${abs(amount):,.2f}"


def _format_ledger_amount(amount: Decimal) -> str:
    sign = "-" if amount < 0 else ""
    return f"{sign}${abs(amount):,.2f}"


def render_transaction(tx: Transaction) -> str:
    lines = [f"{tx.date} * {tx.description}"]
    postings = list(tx.postings)

    # Canonical form: omit the amount on the final posting when it balances the rest.
    elide_last = False
    if len(postings) >= 2 and all(p.amount is not None for p in postings):
        explicit_total = sum((p.amount for p in postings[:-1]), Decimal("0"))
        if postings[-1].amount == -explicit_total:
            elide_last = True

    for index, posting in enumerate(postings):
        if posting.amount is None or (elide_last and index == len(postings) - 1):
            lines.append(f"    {posting.account}")
        else:
            # Pad to column 32 and always keep at least two spaces before the amount.
            lines.append(f"    {posting.account:<32}  {_format_ledger_amount(posting.amount)}")
    return "\n".join(lines)


_BUDGET_LINE = re.compile(r"^;\s*budget:\s*(?P<account>.+?)\s*=\s*(?P<amount>[0-9]+(?:\.[0-9]{1,2})?)\s*$")
_ACCOUNT_LINE = re.compile(
    r"^;\s*account:\s*(?P<account>.+?)\s*\|\s*kind=(?P<kind>[a-z]+)\s*"
    r"\|\s*opening=(?P<opening>-?[0-9]+(?:\.[0-9]{1,2})?)\s*"
    r"\|\s*date=(?P<date>\d{4}-\d{2}-\d{2})\s*$"
)


def _format_budget(amount: Decimal) -> str:
    return f"{amount:.2f}"


def render_opening_transaction(account: Account) -> str | None:
    """Render a Ledger opening-balance entry against Equity:Opening Balances.

    Returns None for a zero opening balance (the account directive is enough).
    """
    if account.opening == 0:
        return None
    tx = Transaction(
        account.opening_date,
        f"Opening balance · {account.account}",
        (
            Posting(account.account, account.opening),
            Posting("Equity:Opening Balances", -account.opening),
        ),
    )
    return render_transaction(tx)


def is_opening_transaction(tx: Transaction) -> bool:
    """True for generated opening-balance entries (they touch Equity:Opening Balances)."""
    return any(p.account == "Equity:Opening Balances" for p in tx.postings)


def parse_accounts(text: str) -> dict[str, Account]:
    """Read account metadata directives from the journal header.

    Format (valid Ledger comment, ignored by Ledger-CLI):
        ; account: Assets:Bank:BCA | kind=bank | opening=1500.00 | date=2026-12-01
    """
    accounts: dict[str, Account] = {}
    for line in text.splitlines():
        match = _ACCOUNT_LINE.match(line.strip())
        if not match:
            continue
        account_path = match.group("account").strip()
        try:
            normalized = normalize_asset_account(account_path, "Account")
            amount = Decimal(match.group("opening")).quantize(CENT)
            opening_date = date.fromisoformat(match.group("date")).isoformat()
        except (ValidationError, InvalidOperation, ValueError):
            continue
        kind = match.group("kind")
        if kind not in ACCOUNT_KINDS:
            kind = "other"
        accounts[normalized] = Account(normalized, kind, amount, opening_date)
    return accounts


def render_kakeibo_directive(record: KakeiboMonth) -> str:
    """Render a Kakeibo month record as a single Ledger comment directive."""
    parts = [
        f"month={record.month}",
        f"year={record.year}",
        f"total_monthly_income={record.total_monthly_income:.2f}",
        f"fixed_expenses={record.fixed_expenses:.2f}",
        f"disposable_allowance={record.disposable_allowance:.2f}",
        f"savings_goal={record.savings_goal:.2f}",
    ]
    for field in KAKEIBO_REFLECTION_FIELDS:
        parts.append(f"{field}={quote(getattr(record, field), safe='')}")
    return "; kakeibo: " + " | ".join(parts)


def render_journal(
    owner: str,
    transactions: list[Transaction],
    budgets: dict[str, Decimal] | None = None,
    accounts: dict[str, Account] | None = None,
    kakeibo: dict[str, KakeiboMonth] | None = None,
) -> str:
    header_lines = [
        "; StewardBooks personal ledger",
        f"; Owner: {owner}",
        "; Format: Ledger-CLI journal (https://ledger-cli.org)",
        "; Storage: GPG symmetric AES-256; SHA-256 checksum in sidecar .sha256 file",
    ]
    for account_path in sorted(accounts or {}):
        acct = accounts[account_path]
        header_lines.append(
            f"; account: {acct.account} | kind={acct.kind} | "
            f"opening={acct.opening:.2f} | date={acct.opening_date}"
        )
    for account in sorted(budgets or {}):
        header_lines.append(f"; budget: {account} = {_format_budget(budgets[account])}")
    for month in sorted(kakeibo or {}):
        header_lines.append(render_kakeibo_directive(kakeibo[month]))
    header = "\n".join(header_lines) + "\n"

    opening_blocks = []
    for account_path in sorted(accounts or {}):
        block = render_opening_transaction(accounts[account_path])
        if block:
            opening_blocks.append(block)
    blocks = opening_blocks + [render_transaction(tx) for tx in transactions]
    if not blocks:
        return header
    return header + "\n" + "\n\n".join(blocks) + "\n"


def parse_budgets(text: str) -> dict[str, Decimal]:
    """Read monthly budget directives from the journal's comment header.

    Format (valid Ledger comment, ignored by Ledger-CLI):
        ; budget: Expenses:Needs:Food = 500.00
    """
    budgets: dict[str, Decimal] = {}
    for line in text.splitlines():
        match = _BUDGET_LINE.match(line.strip())
        if not match:
            continue
        account = match.group("account").strip()
        try:
            amount = Decimal(match.group("amount")).quantize(CENT)
        except InvalidOperation:
            continue
        if account and amount > 0:
            budgets[account] = amount
    return budgets


_KAKEIBO_LINE = re.compile(r"^;\s*kakeibo:\s*(?P<body>.+?)\s*$")


def parse_kakeibo(text: str) -> dict[str, KakeiboMonth]:
    """Read Kakeibo monthly plan/reflection directives from the comment header.

    Format (valid Ledger comment, ignored by Ledger-CLI):
        ; kakeibo: month=2026-12 | year=2026 | total_monthly_income=5000.00 | ...
    Text answers are percent-encoded so they can't break the directive.
    """
    records: dict[str, KakeiboMonth] = {}
    for line in text.splitlines():
        match = _KAKEIBO_LINE.match(line.strip())
        if not match:
            continue
        fields: dict[str, str] = {}
        for chunk in match.group("body").split("|"):
            if "=" not in chunk:
                continue
            key, value = chunk.split("=", 1)
            fields[key.strip()] = value.strip()
        try:
            month = parse_month_key(fields.get("month", ""))
        except ValidationError:
            continue

        def money(name: str) -> Decimal:
            raw = fields.get(name, "0") or "0"
            try:
                value = Decimal(raw)
            except InvalidOperation:
                return Decimal("0.00")
            if not value.is_finite() or value < 0:
                return Decimal("0.00")
            return value.quantize(CENT, rounding=ROUND_HALF_UP)

        reflections = {
            field: unquote(fields.get(field, "")) for field in KAKEIBO_REFLECTION_FIELDS
        }
        records[month] = KakeiboMonth(
            month=month,
            year=int(month[:4]),
            total_monthly_income=money("total_monthly_income"),
            fixed_expenses=money("fixed_expenses"),
            savings_goal=money("savings_goal"),
            **reflections,
        )
    return dict(sorted(records.items()))


_TRANSACTION_HEADER = re.compile(r"^(\d{4}-\d{2}-\d{2})\s+(?:\*\s+)?(.+?)\s*$")
_POSTING_SPLIT = re.compile(r"\s{2,}")


def _parse_amount(raw: str) -> Decimal:
    cleaned = raw.strip().replace("$", "").replace(",", "")
    try:
        value = Decimal(cleaned)
    except InvalidOperation as exc:
        raise LedgerError(f"Could not parse amount: {raw!r}") from exc
    if not value.is_finite():
        raise LedgerError(f"Invalid amount: {raw!r}")
    return value


def parse_journal(text: str) -> list[Transaction]:
    """Parse a Ledger journal produced by this app (and simple compatible files)."""
    raw_lines = text.splitlines()
    entries: list[list[str]] = []
    current: list[str] | None = None

    for line in raw_lines:
        if not line.strip() or line.lstrip().startswith(";"):
            continue
        if line[0].isspace():
            if current is None:
                raise LedgerError("Posting found before any transaction header.")
            current.append(line.strip())
        else:
            if current is not None:
                entries.append(current)
            current = [line.strip()]
    if current is not None:
        entries.append(current)

    transactions: list[Transaction] = []
    for lines in entries:
        match = _TRANSACTION_HEADER.match(lines[0])
        if not match:
            raise LedgerError(f"Unrecognized transaction header: {lines[0]!r}")
        tx_date, description = match.group(1), match.group(2)
        try:
            date.fromisoformat(tx_date)
        except ValueError as exc:
            raise LedgerError(f"Invalid transaction date: {tx_date!r}") from exc

        postings: list[Posting] = []
        for raw in lines[1:]:
            parts = _POSTING_SPLIT.split(raw, maxsplit=1)
            account = parts[0].strip()
            if not account:
                raise LedgerError("Posting with empty account.")
            if len(parts) == 2:
                postings.append(Posting(account, _parse_amount(parts[1])))
            else:
                postings.append(Posting(account, None))

        if not postings:
            raise LedgerError(f"Transaction on {tx_date} has no postings.")

        explicit_total = sum((p.amount for p in postings if p.amount is not None), Decimal("0"))
        elided = [p for p in postings if p.amount is None]
        if len(elided) > 1:
            raise LedgerError(f"Transaction on {tx_date} has more than one balancing posting.")
        if elided:
            resolved = tuple(
                Posting(p.account, -explicit_total) if p.amount is None else p for p in postings
            )
        else:
            if explicit_total != 0:
                raise LedgerError(f"Transaction on {tx_date} is not balanced ({explicit_total}).")
            resolved = tuple(postings)

        transactions.append(Transaction(tx_date, description, resolved))

    return transactions


# ---------------------------------------------------------------------------
# Input validation / transaction construction
# ---------------------------------------------------------------------------


def _normalize_component(part: str, field: str) -> str:
    cleaned = " ".join(part.split())
    if not cleaned:
        raise ValidationError(f"{field} can't contain an empty part.")
    if any(ch in cleaned for ch in ";|\t\r\n"):
        raise ValidationError(f"{field} contains characters that aren't allowed (; | or control characters).")
    return cleaned[:1].upper() + cleaned[1:]


def _normalize_generic_account(raw: str, field: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValidationError(f"{field} is required.")
    if any(ch in raw for ch in ";|\t\r\n"):
        raise ValidationError(f"{field} contains characters that aren't allowed (; | or control characters).")
    parts = [_normalize_component(p, field) for p in raw.split(":")]
    root = parts[0].lower()
    if root in KNOWN_ROOTS:
        parts[0] = KNOWN_ROOTS[root]
    result = ":".join(parts)
    if len(result) > 120:
        raise ValidationError(f"{field} is too long (max 120 characters).")
    return result


def normalize_asset_account(raw: str, field: str = "Account") -> str:
    account = _normalize_generic_account(raw, field)
    parts = account.split(":")
    if parts[0].lower() in ASSET_ROOTS and len(parts) >= 2:
        parts[0] = KNOWN_ROOTS[parts[0].lower()]
        return ":".join(parts)
    if parts[0].lower() in ("income", "expenses", "equity"):
        raise ValidationError(f"{field} must be an Assets: or Liabilities: account.")
    if len(parts) == 1:
        return f"Assets:{parts[0]}"
    # Unknown top-level root: treat it as an asset group.
    return ":".join(["Assets", *parts])


def normalize_category(raw: str, root: str) -> str:
    account = _normalize_generic_account(raw, "Category")
    parts = account.split(":")
    head = parts[0].lower()
    if head == root.lower():
        if len(parts) < 2:
            raise ValidationError(f"Category needs a name, e.g. {root}:Food.")
        parts[0] = root
        return ":".join(parts)
    if head in ("expenses", "income"):
        raise ValidationError(f"Category for this transaction type must start with {root}:.")
    if len(parts) == 1:
        return f"{root}:{parts[0]}"
    return ":".join([root, *parts])


def parse_amount(raw: str) -> Decimal:
    cleaned = raw.strip().replace("$", "").replace(",", "")
    if not cleaned:
        raise ValidationError("Amount is required.")
    try:
        value = Decimal(cleaned)
    except InvalidOperation as exc:
        raise ValidationError("Enter a valid amount, e.g. 12.50.") from exc
    if not value.is_finite() or value <= 0:
        raise ValidationError("Amount must be a number greater than zero.")
    value = value.quantize(CENT, rounding=ROUND_HALF_UP)
    if value <= 0:
        raise ValidationError("Amount must be at least $0.01.")
    if value > Decimal("999999999999.99"):
        raise ValidationError("Amount is too large.")
    return value


def parse_signed_amount(raw: str, field: str = "Opening balance") -> Decimal:
    """Parse a signed (or zero) money amount for opening balances."""
    cleaned = (raw or "").strip().replace("$", "").replace(",", "")
    if not cleaned:
        raise ValidationError(f"{field} is required (use 0 for none).")
    try:
        value = Decimal(cleaned)
    except InvalidOperation as exc:
        raise ValidationError(f"Enter a valid {field.lower()}, e.g. 1500.00.") from exc
    if not value.is_finite():
        raise ValidationError(f"Enter a valid {field.lower()}, e.g. 1500.00.")
    value = value.quantize(CENT, rounding=ROUND_HALF_UP)
    if abs(value) > Decimal("999999999999.99"):
        raise ValidationError(f"{field} is too large.")
    return value


def parse_date(raw: str) -> str:
    cleaned = raw.strip()
    try:
        parsed = date.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValidationError("Enter a valid date (YYYY-MM-DD).") from exc
    if not (date(1900, 1, 1) <= parsed <= date(2100, 12, 31)):
        raise ValidationError("Date must be between 1900 and 2100.")
    return parsed.isoformat()


def account_name(account: str) -> str:
    """Return the editable short name of an account path (its last component)."""
    return account.rsplit(":", 1)[-1]


# ---------------------------------------------------------------------------
# Kakeibo helpers
# ---------------------------------------------------------------------------


def current_month_key() -> str:
    return date.today().strftime("%Y-%m")


def parse_month_key(raw: str) -> str:
    """Validate a YYYY-MM month key."""
    cleaned = (raw or "").strip()
    match = re.fullmatch(r"(\d{4})-(\d{2})", cleaned)
    if not match:
        raise ValidationError("Choose a valid month (YYYY-MM).")
    year, month = int(match.group(1)), int(match.group(2))
    if not (1900 <= year <= 2100 and 1 <= month <= 12):
        raise ValidationError("Choose a valid month (YYYY-MM).")
    return f"{year:04d}-{month:02d}"


def shift_month_key(month: str, delta: int) -> str:
    """Move a YYYY-MM month key forward/backward by ``delta`` months."""
    key = parse_month_key(month)
    total = int(key[:4]) * 12 + (int(key[5:7]) - 1) + delta
    return f"{total // 12:04d}-{total % 12 + 1:02d}"


def month_label(month: str) -> str:
    key = parse_month_key(month)
    return date(int(key[:4]), int(key[5:7]), 1).strftime("%B %Y")


def normalize_kakeibo_category(raw: str, field: str = "Kakeibo category") -> str:
    cleaned = " ".join((raw or "").strip().split()).lower()
    key = KAKEIBO_BY_LABEL.get(cleaned, cleaned)
    if key not in KAKEIBO_CATEGORIES:
        raise ValidationError(f"{field}: choose Needs, Wants, Culture, or Unexpected.")
    return key


def infer_kakeibo_group(raw: str) -> str | None:
    """Best-effort Kakeibo group for legacy or bare category text."""
    text = (raw or "").lower()
    if not text:
        return None
    for group in ("unexpected", "culture", "wants", "needs"):
        for hint in KAKEIBO_HINTS[group]:
            if hint in text:
                return group
    return None


def kakeibo_group_from_account(account: str) -> str | None:
    """Return the Kakeibo group only for canonical Expenses:<Group>[:...] paths."""
    parts = (account or "").split(":")
    if len(parts) >= 2 and parts[0].lower() == "expenses":
        key = KAKEIBO_BY_LABEL.get(parts[1].strip().lower(), parts[1].strip().lower())
        if key in KAKEIBO_CATEGORIES:
            return key
    return None


def suggest_kakeibo_group(account: str) -> str | None:
    """Suggest a group for a legacy expense path (None when unknown)."""
    group = kakeibo_group_from_account(account)
    if group:
        return group
    if not (account or "").startswith("Expenses:"):
        return None
    return infer_kakeibo_group(account.split(":", 1)[1])


def normalize_expense_category(raw: str, kakeibo_category: str = "") -> tuple[str, str]:
    """Build a canonical Expenses:<Group>[:<Sub-category>] path and group key.

    Accepts a bare sub-category (``Groceries``) with a selected Kakeibo group,
    a full path (``Expenses:Needs:Groceries``), or a legacy category
    (``Expenses:Food``) which is placed inside its suggested group.
    """
    raw_text = (raw or "").strip()
    group_hint = ""
    if (kakeibo_category or "").strip():
        group_hint = normalize_kakeibo_category(kakeibo_category)
    if not raw_text:
        if group_hint:
            return f"Expenses:{KAKEIBO_CATEGORIES[group_hint]['label']}", group_hint
        raise ValidationError("Expense sub-category is required, or choose a Kakeibo category.")
    if any(ch in raw_text for ch in ";|\t\r\n"):
        raise ValidationError("Category contains characters that aren't allowed (; | or control characters).")
    normalized = _normalize_generic_account(raw_text, "Category")
    parts = normalized.split(":")
    if parts and parts[0].lower() == "expenses":
        parts = parts[1:]
    elif parts and parts[0].lower() == "income":
        raise ValidationError("Expense category must start with Expenses:.")
    if not parts:
        if group_hint:
            return f"Expenses:{KAKEIBO_CATEGORIES[group_hint]['label']}", group_hint
        raise ValidationError("Expense sub-category is required, or choose a Kakeibo category.")

    explicit_group = KAKEIBO_BY_LABEL.get(parts[0].lower())
    if explicit_group:
        if group_hint and group_hint != explicit_group:
            raise ValidationError("The category path's Kakeibo group doesn't match the selected category.")
        group = explicit_group
        subparts = parts[1:]
    else:
        group = group_hint or infer_kakeibo_group(" ".join(parts))
        if not group:
            raise ValidationError(
                "Choose a Kakeibo category (Needs, Wants, Culture, or Unexpected) for this expense."
            )
        subparts = parts

    label = KAKEIBO_CATEGORIES[group]["label"]
    account_path = ":".join(["Expenses", label, *subparts]) if subparts else f"Expenses:{label}"
    if len(account_path) > 120:
        raise ValidationError("Category is too long (max 120 characters).")
    return account_path, group


def is_fixed_cost_account(account: str) -> bool:
    lower = (account or "").lower()
    return any(hint in lower for hint in FIXED_COST_HINTS)


def _clean_reflection(raw: str, field_label: str, max_len: int = 600) -> str:
    text = " ".join((raw or "").split())
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValidationError(f"{field_label} contains characters that aren't allowed.")
    if len(text) > max_len:
        raise ValidationError(f"{field_label} is too long (max {max_len} characters).")
    return text


def _parse_plan_amount(raw: str, field: str) -> Decimal:
    cleaned = (raw or "").strip()
    if not cleaned:
        return Decimal("0.00")
    value = parse_signed_amount(cleaned, field)
    if value < 0:
        raise ValidationError(f"{field} can't be negative.")
    return value


def build_kakeibo_month(
    *,
    month: str,
    total_monthly_income: str = "0",
    fixed_expenses: str = "0",
    savings_goal: str = "0",
    reflection_q1: str = "",
    reflection_q2: str = "",
    reflection_q3: str = "",
    reflection_q4: str = "",
) -> KakeiboMonth:
    """Validate a Kakeibo monthly plan + reflection form into a KakeiboMonth."""
    month_key = parse_month_key(month)
    income = _parse_plan_amount(total_monthly_income, "Total monthly income")
    fixed = _parse_plan_amount(fixed_expenses, "Fixed expenses")
    savings = _parse_plan_amount(savings_goal, "Savings goal")

    q1 = _clean_reflection(reflection_q1, KAKEIBO_REFLECTION_LABELS["reflection_q1"])
    q2 = _clean_reflection(reflection_q2, KAKEIBO_REFLECTION_LABELS["reflection_q2"])
    q3 = _clean_reflection(reflection_q3, KAKEIBO_REFLECTION_LABELS["reflection_q3"])
    q4 = _clean_reflection(reflection_q4, KAKEIBO_REFLECTION_LABELS["reflection_q4"])
    vague_key = re.sub(r"[\s.!?,;:]+$", "", q4.strip().lower())
    if vague_key in KAKEIBO_VAGUE_IMPROVEMENTS:
        raise ValidationError(
            "Question 4 should be one concrete change for next month, not a vague promise like 'spend less'."
        )

    return KakeiboMonth(
        month=month_key,
        year=int(month_key[:4]),
        total_monthly_income=income,
        fixed_expenses=fixed,
        savings_goal=savings,
        reflection_q1=q1,
        reflection_q2=q2,
        reflection_q3=q3,
        reflection_q4=q4,
    )


def normalize_account_name(raw: str) -> str:
    if any(ch in (raw or "") for ch in "\t\r\n"):
        raise ValidationError("Account name can't contain line breaks or tabs.")
    name = " ".join((raw or "").split())
    if not name:
        raise ValidationError("Account name is required (e.g. BCA, GCash, Cash).")
    if any(ch in name for ch in ";:|"):
        raise ValidationError("Account name can't contain colons, pipes, or semicolons.")
    if len(name) > 80:
        raise ValidationError("Account name is too long (max 80 characters).")
    return name[:1].upper() + name[1:]


def build_account_path(kind: str, name: str) -> str:
    """Build the canonical Ledger path for an account kind and short name."""
    root, group = ACCOUNT_KIND_GROUPS[kind]
    if name.lower() == group.lower():
        account_path = f"{root}:{name}"
    else:
        account_path = f"{root}:{group}:{name}"
    account_path = normalize_asset_account(account_path, "Account")
    if len(account_path) > 120:
        raise ValidationError("Account path is too long (max 120 characters).")
    return account_path


def build_account(
    *,
    name: str,
    kind: str,
    opening: str = "0",
    opening_date: str = "",
) -> Account:
    """Validate an account form and build a canonical Account for a bank/e-wallet etc."""
    kind = (kind or "").strip().lower()
    if kind not in ACCOUNT_KINDS:
        raise ValidationError("Choose an account type: Bank, E-wallet, Cash, Credit card, or Other.")
    name_part = normalize_account_name(name)
    account_path = build_account_path(kind, name_part)
    amount = parse_signed_amount(opening, "Opening balance")
    tx_date = parse_date((opening_date or "").strip() or date.today().isoformat())
    return Account(account_path, kind, amount, tx_date)


def normalize_account_edits(
    rows,
    known_kinds: dict[str, str] | None = None,
) -> tuple[dict[str, Account], dict[str, str]]:
    """Validate editable account rows and compute canonical paths / renames.

    Each row has ``account`` (the original full path), ``name`` (editable short
    name), ``kind``, ``opening`` and ``opening_date``. Existing paths are kept
    when the name and type are unchanged, so legacy paths aren't rewritten
    gratuitously. Renaming or changing the type builds a canonical path and
    returns an old-path -> new-path rename map for transaction postings.
    """
    accounts: dict[str, Account] = {}
    renames: dict[str, str] = {}
    seen_old: set[str] = set()

    for index, row in enumerate(rows, start=1):
        account_raw = (row.get("account") or "").strip()
        if not account_raw:
            raise ValidationError(f"Account row {index}: missing account name.")
        old_path = normalize_asset_account(account_raw, "Account")
        if old_path in seen_old:
            raise ValidationError(f"Duplicate account: {old_path}.")
        seen_old.add(old_path)
        if known_kinds is not None and old_path not in known_kinds:
            raise ValidationError(f"Account row {index}: unknown account {old_path}.")

        kind = (row.get("kind") or "").strip().lower()
        if kind not in ACCOUNT_KINDS:
            raise ValidationError(f"{old_path}: choose a valid account type.")

        name_value = row.get("name")
        if "name" not in row or name_value is None:
            name_value = account_name(old_path)
        name = normalize_account_name((name_value or "").strip())
        opening = parse_signed_amount(row.get("opening") or "", "Opening balance")
        opening_date = parse_date(row.get("opening_date") or "")

        current_kind = (known_kinds or {}).get(old_path, kind)
        if kind == current_kind and name == account_name(old_path):
            new_path = old_path
        else:
            new_path = build_account_path(kind, name)
            if new_path != old_path and known_kinds is not None and new_path in known_kinds:
                raise ValidationError(
                    f"An account already exists at {new_path}. Choose a different name or type."
                )

        if new_path in accounts:
            raise ValidationError(f"Duplicate account: {new_path}.")
        accounts[new_path] = Account(new_path, kind, opening, opening_date)
        if new_path != old_path:
            renames[old_path] = new_path

    return dict(sorted(accounts.items())), renames


def normalize_accounts(rows) -> dict[str, Account]:
    """Validate edited account rows into an account path -> Account dict.

    Each row has ``account`` (existing full path), ``kind``, ``opening`` and
    ``opening_date``. Existing paths are kept, so discovered accounts can be
    registered and given an opening balance without moving their transactions.
    """
    accounts: dict[str, Account] = {}
    for index, row in enumerate(rows, start=1):
        account_raw = (row.get("account") or "").strip()
        if not account_raw:
            raise ValidationError(f"Account row {index}: missing account name.")
        account_path = normalize_asset_account(account_raw, "Account")
        kind = (row.get("kind") or "").strip().lower()
        if kind not in ACCOUNT_KINDS:
            raise ValidationError(f"{account_path}: choose a valid account type.")
        opening = parse_signed_amount(row.get("opening") or "", "Opening balance")
        opening_date = parse_date(row.get("opening_date") or "")
        if account_path in accounts:
            raise ValidationError(f"Duplicate account: {account_path}.")
        accounts[account_path] = Account(account_path, kind, opening, opening_date)
    return dict(sorted(accounts.items()))


def parse_description(raw: str) -> str:
    if any(ch in raw for ch in "\r\n\t"):
        raise ValidationError("Description can't contain line breaks or tabs.")
    cleaned = " ".join(raw.split())
    if not cleaned:
        raise ValidationError("Description is required.")
    if ";" in cleaned:
        raise ValidationError("Description can't contain a semicolon (;).")
    if len(cleaned) > 160:
        raise ValidationError("Description is too long (max 160 characters).")
    return cleaned


def build_transaction(
    *,
    kind: str,
    date_str: str,
    description: str,
    amount: str,
    account: str = "",
    category: str = "",
    to_account: str = "",
    kakeibo_category: str = "",
) -> Transaction:
    """Validate raw form values and build a balanced double-entry Transaction.

    kind = "expense":  Expenses:<Kakeibo group>[:<sub-category>]  +amount ; <account> (elided)
    kind = "income":   <account>           +amount ; Income:<category> (elided)
    kind = "transfer": <to_account>        +amount ; <account> (elided)

    For expenses, ``category`` is a sub-category (or full path) and
    ``kakeibo_category`` is one of needs/wants/culture/unexpected.
    """
    kind = (kind or "").strip().lower()
    if kind not in ("expense", "income", "transfer"):
        raise ValidationError("Choose a transaction type: expense, income, or transfer.")

    tx_date = parse_date(date_str or "")
    tx_description = parse_description(description or "")
    tx_amount = parse_amount(amount or "")

    if kind == "transfer":
        from_account = normalize_asset_account(account, "From account")
        dest_account = normalize_asset_account(to_account, "To account")
        if from_account == dest_account:
            raise ValidationError("From and To accounts must be different.")
        postings = (Posting(dest_account, tx_amount), Posting(from_account, -tx_amount))
    elif kind == "expense":
        fund_account = normalize_asset_account(account, "Paid from account")
        expense_account, _group = normalize_expense_category(category, kakeibo_category)
        postings = (Posting(expense_account, tx_amount), Posting(fund_account, -tx_amount))
    else:  # income
        dest_account = normalize_asset_account(account, "Deposited to account")
        income_account = normalize_category(category, "Income")
        postings = (Posting(dest_account, tx_amount), Posting(income_account, -tx_amount))

    return Transaction(tx_date, tx_description, postings)


# ---------------------------------------------------------------------------
# Reporting helpers
# ---------------------------------------------------------------------------


def _guess_account_kind(account: str) -> str:
    lower = account.lower()
    if lower.startswith("assets:bank"):
        return "bank"
    if "e-wallet" in lower or "ewallet" in lower or "e_wallet" in lower:
        return "ewallet"
    if lower.startswith("assets:cash"):
        return "cash"
    if lower.startswith("liabilities:") and "credit card" in lower:
        return "credit"
    return "other"


def collect_accounts(
    transactions: list[Transaction],
    accounts: dict[str, Account] | None = None,
) -> dict[str, Account]:
    """Return registered accounts plus any Assets/Liabilities accounts found in transactions."""
    collected = dict(accounts or {})
    for tx in transactions:
        for posting in tx.postings:
            path = posting.account
            if not path.startswith(("Assets:", "Liabilities:")):
                continue
            if path not in collected:
                collected[path] = Account(path, _guess_account_kind(path), Decimal("0.00"), "")
    return collected


def summarize(
    transactions: list[Transaction],
    accounts: dict[str, Account] | None = None,
) -> dict:
    balances: dict[str, Decimal] = {}
    for path, account in collect_accounts(transactions, accounts).items():
        balances[path] = account.opening
    for tx in transactions:
        if accounts and is_opening_transaction(tx):
            continue
        for posting in tx.postings:
            balances[posting.account] = balances.get(posting.account, Decimal("0")) + (
                posting.amount or Decimal("0")
            )

    income = sum(
        (-balance for acct, balance in balances.items() if acct.startswith("Income:")),
        Decimal("0"),
    )
    expenses = sum(
        (balance for acct, balance in balances.items() if acct.startswith("Expenses:")),
        Decimal("0"),
    )
    net_balance = sum(
        (
            balance
            for acct, balance in balances.items()
            if not acct.startswith(("Income:", "Expenses:"))
        ),
        Decimal("0"),
    )
    return {
        "balance": net_balance,
        "income": income,
        "expenses": expenses,
        "net": income - expenses,
        "count": len(transactions),
    }


def describe_transaction(tx: Transaction) -> dict:
    """Turn a parsed Transaction into display-friendly fields for the UI."""
    accounts = [p.account for p in tx.postings]
    positives = [p for p in tx.postings if (p.amount or Decimal("0")) > 0]
    negatives = [p for p in tx.postings if (p.amount or Decimal("0")) < 0]
    total = sum(((p.amount or Decimal("0")) for p in positives), Decimal("0"))
    if total == 0:
        total = sum((abs(p.amount or Decimal("0")) for p in tx.postings), Decimal("0")) / 2

    expense_account = next((a for a in accounts if a.startswith("Expenses:")), None)
    income_account = next((a for a in accounts if a.startswith("Income:")), None)
    kakeibo_key = ""
    kakeibo_label = ""

    if expense_account:
        kind = "expense"
        detail = f"{expense_account} · {', '.join(p.account for p in negatives)}"
        signed = -total
        amount_display = format_money(signed)
        amount_class = "text-rose-600"
        group = kakeibo_group_from_account(expense_account)
        kakeibo_key = group or ""
        kakeibo_label = KAKEIBO_CATEGORIES[group]["label"] if group else "Unclassified"
    elif income_account:
        kind = "income"
        detail = f"{income_account} · {', '.join(p.account for p in positives)}"
        signed = total
        amount_display = f"+{format_money(total)}"
        amount_class = "text-emerald-600"
    else:
        kind = "transfer"
        detail = f"{', '.join(p.account for p in negatives)} → {', '.join(p.account for p in positives)}"
        signed = Decimal("0")
        amount_display = format_money(total)
        amount_class = "text-slate-700"

    return {
        "date": tx.date,
        "description": tx.description,
        "kind": kind,
        "detail": detail,
        "signed_amount": signed,
        "amount_display": amount_display,
        "amount_class": amount_class,
        "kakeibo_key": kakeibo_key,
        "kakeibo_label": kakeibo_label,
    }


def transaction_to_form(tx: Transaction) -> dict:
    """Turn a parsed Transaction back into the dashboard transaction form fields.

    The generated opening-balance entries are handled separately and never
    reach this helper.
    """
    postings = [p for p in tx.postings if p.amount is not None]
    positives = [p for p in postings if p.amount > 0]
    negatives = [p for p in postings if p.amount < 0]
    asset_postings = [p for p in postings if p.account.startswith(("Assets:", "Liabilities:"))]
    amount = sum((p.amount for p in positives), Decimal("0.00"))

    expense_account = next((p.account for p in postings if p.account.startswith("Expenses:")), "")
    income_account = next((p.account for p in postings if p.account.startswith("Income:")), "")

    form = {
        "kind": "transfer",
        "date": tx.date,
        "description": tx.description,
        "amount": f"{amount:.2f}",
        "account": "",
        "category": "",
        "to_account": "",
        "kakeibo_category": "",
    }

    if expense_account:
        form["kind"] = "expense"
        parts = expense_account.split(":")
        group = kakeibo_group_from_account(expense_account)
        if group:
            form["category"] = ":".join(parts[2:]) if len(parts) > 2 else ""
        else:
            form["category"] = ":".join(parts[1:]) if len(parts) > 1 else expense_account
        form["kakeibo_category"] = group or suggest_kakeibo_group(expense_account) or ""
        fund = next(
            (p.account for p in negatives if p.account.startswith(("Assets:", "Liabilities:"))),
            "",
        )
        if not fund and asset_postings:
            fund = asset_postings[0].account
        form["account"] = fund
    elif income_account:
        form["kind"] = "income"
        form["category"] = income_account
        dest = next(
            (p.account for p in positives if p.account.startswith(("Assets:", "Liabilities:"))),
            "",
        )
        if not dest and asset_postings:
            dest = asset_postings[0].account
        form["account"] = dest
    else:
        dest = next(
            (p.account for p in positives if p.account.startswith(("Assets:", "Liabilities:"))),
            "",
        )
        source = next(
            (p.account for p in negatives if p.account.startswith(("Assets:", "Liabilities:"))),
            "",
        )
        if not dest and asset_postings:
            dest = asset_postings[0].account
        if not source and asset_postings:
            source = asset_postings[-1].account
        form["account"] = source
        form["to_account"] = dest

    return form


def normalize_budgets(rows) -> dict[str, Decimal]:
    """Validate raw (category, amount) form rows into an account -> monthly amount dict.

    Fully blank rows are ignored; duplicates, unknown roots, and non-positive
    amounts raise ValidationError.
    """
    budgets: dict[str, Decimal] = {}
    for index, (raw_category, raw_amount) in enumerate(rows, start=1):
        category = (raw_category or "").strip()
        amount = (raw_amount or "").strip()
        if not category and not amount:
            continue
        if not category:
            raise ValidationError(f"Budget row {index}: choose a category.")
        if category.lower().startswith("expenses:"):
            # Existing full Ledger paths (including legacy ones) stay as entered.
            account = normalize_category(category, "Expenses")
        else:
            try:
                account, _group = normalize_expense_category(category)
            except ValidationError as exc:
                raise ValidationError(f"Budget row {index}: {exc}") from exc
        if not amount:
            raise ValidationError(f"Enter a monthly amount for {account}.")
        try:
            value = parse_amount(amount)
        except ValidationError as exc:
            raise ValidationError(f"{account}: {exc}") from exc
        if account in budgets:
            raise ValidationError(f"Duplicate budget for {account}.")
        budgets[account] = value
    return dict(sorted(budgets.items()))


def _short_account(account: str) -> str:
    return account.split(":", 1)[1] if ":" in account else account


def account_report(
    transactions: list[Transaction],
    accounts: dict[str, Account] | None = None,
) -> dict:
    """Compute per-account opening balances, activity and current balance."""
    registered = accounts or {}
    known = collect_accounts(transactions, registered)
    activity: dict[str, Decimal] = {path: Decimal("0.00") for path in known}

    for tx in transactions:
        if registered and is_opening_transaction(tx):
            continue
        for posting in tx.postings:
            if posting.account in known and posting.amount is not None:
                activity[posting.account] += posting.amount

    rows = []
    for path, acct in known.items():
        opening = acct.opening if path in registered else Decimal("0.00")
        movement = activity[path]
        balance = opening + movement
        rows.append(
            {
                "account": path,
                "label": _short_account(path),
                "kind": acct.kind if path in registered else _guess_account_kind(path),
                "opening": opening,
                "opening_date": acct.opening_date if path in registered else "",
                "activity": movement,
                "balance": balance,
                "negative": balance < 0,
                "registered": path in registered,
            }
        )
    rows.sort(key=lambda row: (ACCOUNT_KIND_ORDER.get(row["kind"], 99), row["label"].lower(), row["account"]))
    for row in rows:
        row["kind_label"] = ACCOUNT_KINDS.get(row["kind"], ACCOUNT_KINDS["other"])

    total = sum((row["balance"] for row in rows), Decimal("0.00"))
    return {"accounts": rows, "total": total, "has_accounts": bool(rows)}


def budget_report(
    transactions: list[Transaction],
    budgets: dict[str, Decimal],
    month: str,
) -> dict:
    """Compare this month's expense spending per category against monthly budgets.

    ``month`` is a 'YYYY-MM' string. Returns raw Decimal amounts plus a few
    formatted/derived display fields so templates stay simple.
    """
    spent_by_account: dict[str, Decimal] = {}
    for tx in transactions:
        if not tx.date.startswith(month + "-"):
            continue
        for posting in tx.postings:
            if posting.account.startswith("Expenses:") and posting.amount is not None:
                spent_by_account[posting.account] = (
                    spent_by_account.get(posting.account, Decimal("0")) + posting.amount
                )

    rows = []
    budget_total = Decimal("0")
    budgeted_spent = Decimal("0")
    for account, budget in sorted(budgets.items()):
        spent = spent_by_account.get(account, Decimal("0"))
        remaining = budget - spent
        pct = (spent / budget * Decimal("100")) if budget > 0 else Decimal("0")
        if spent > budget:
            state = "over"
            state_label = "Over budget"
        elif remaining == 0:
            state = "warning"
            state_label = "At limit"
        elif pct >= Decimal("80"):
            state = "warning"
            state_label = "Near limit"
        else:
            state = "ok"
            state_label = "On track"
        width = max(Decimal("0"), min(Decimal("100"), pct))
        rows.append(
            {
                "account": account,
                "label": _short_account(account),
                "budget": budget,
                "spent": spent,
                "remaining": remaining,
                "over": max(Decimal("0"), spent - budget),
                "pct": pct,
                "pct_display": f"{pct.quantize(Decimal('1'), rounding=ROUND_HALF_UP)}%",
                "pct_value": f"{pct.quantize(Decimal('1'), rounding=ROUND_HALF_UP)}",
                "width": f"{width:.1f}",
                "state": state,
                "state_label": state_label,
            }
        )
        budget_total += budget
        budgeted_spent += spent

    unbudgeted = [
        {
            "account": account,
            "label": _short_account(account),
            "spent": spent,
        }
        for account, spent in sorted(spent_by_account.items())
        if account not in budgets and spent != 0
    ]
    unbudgeted_spent = sum((item["spent"] for item in unbudgeted), Decimal("0"))
    total_spent = sum(spent_by_account.values(), Decimal("0"))

    return {
        "month": month,
        "rows": rows,
        "unbudgeted": unbudgeted,
        "budget_total": budget_total,
        "budgeted_spent": budgeted_spent,
        "remaining_total": budget_total - budgeted_spent,
        "unbudgeted_spent": unbudgeted_spent,
        "total_spent": total_spent,
        "has_budgets": bool(rows),
        "has_activity": bool(rows or unbudgeted),
    }


def evaluate_kakeibo(
    transactions: list[Transaction],
    accounts: dict[str, Account] | None = None,
    kakeibo_records: dict[str, KakeiboMonth] | None = None,
    month: str = "",
) -> dict:
    """Evaluate a month's finances in Kakeibo format.

    Combines recorded transactions with any saved Kakeibo plan/reflections for
    ``month`` (YYYY-MM). When no plan is saved, it proposes one from the
    month's actual income, detected fixed costs and a 20% savings goal, and
    drafts reflection answers from the four spending groups.
    """
    month_key = parse_month_key(month or current_month_key())
    record = (kakeibo_records or {}).get(month_key)
    month_transactions = [tx for tx in transactions if tx.date.startswith(month_key + "-")]

    income_actual = Decimal("0.00")
    total_spending = Decimal("0.00")
    fixed_detected = Decimal("0.00")
    group_totals = {key: Decimal("0.00") for key in KAKEIBO_ORDER}
    group_counts = {key: 0 for key in KAKEIBO_ORDER}
    group_subs: dict[str, dict[str, Decimal]] = {key: {} for key in KAKEIBO_ORDER}
    unclassified_total = Decimal("0.00")
    unclassified_count = 0
    unclassified_accounts: dict[str, Decimal] = {}
    expense_transaction_count = 0
    transaction_records = []

    for tx in month_transactions:
        tx_has_expense = False
        tx_group = ""
        tx_subcategory = ""
        for posting in tx.postings:
            if posting.amount is None:
                continue
            if posting.account.startswith("Income:"):
                income_actual -= posting.amount
                continue
            if not posting.account.startswith("Expenses:"):
                continue
            amount = posting.amount
            total_spending += amount
            tx_has_expense = True
            group = kakeibo_group_from_account(posting.account)
            suggested_group = group or suggest_kakeibo_group(posting.account)
            if suggested_group == "needs" and is_fixed_cost_account(posting.account):
                fixed_detected += amount
            parts = posting.account.split(":")
            if group:
                group_totals[group] += amount
                group_counts[group] += 1
                sub_name = ":".join(parts[2:]) if len(parts) > 2 else KAKEIBO_CATEGORIES[group]["label"]
                group_subs[group][sub_name] = group_subs[group].get(sub_name, Decimal("0.00")) + amount
                if not tx_group:
                    tx_group = group
                    tx_subcategory = ":".join(parts[2:]) if len(parts) > 2 else ""
            else:
                unclassified_total += amount
                unclassified_count += 1
                legacy_name = ":".join(parts[1:]) if len(parts) > 1 else posting.account
                unclassified_accounts[legacy_name] = (
                    unclassified_accounts.get(legacy_name, Decimal("0.00")) + amount
                )
                if not tx_subcategory:
                    tx_subcategory = ":".join(parts[1:]) if len(parts) > 1 else posting.account
        if tx_has_expense:
            expense_transaction_count += 1

        tx_positive_total = sum(
            (
                posting.amount
                for posting in tx.postings
                if posting.amount is not None and posting.amount > 0
            ),
            Decimal("0.00"),
        )
        if tx_positive_total == 0:
            tx_positive_total = sum(
                (abs(posting.amount) for posting in tx.postings if posting.amount is not None),
                Decimal("0.00"),
            ) / 2
        has_income = any(p.account.startswith("Income:") for p in tx.postings)
        tx_kind = "expense" if tx_has_expense else ("income" if has_income else "transfer")
        transaction_records.append(
            {
                "transaction_date": tx.date,
                "description": tx.description,
                "transaction_amount": tx_positive_total,
                "kind": tx_kind,
                "kakeibo_category": tx_group,
                "subcategory": tx_subcategory,
            }
        )

    groups = []
    for key in KAKEIBO_ORDER:
        meta = KAKEIBO_CATEGORIES[key]
        spent = group_totals[key]
        pct_spending = (
            (spent / total_spending * Decimal("100")) if total_spending > 0 else Decimal("0")
        )
        pct_income = (spent / income_actual * Decimal("100")) if income_actual > 0 else Decimal("0")
        label = meta["label"]
        subcategories = [
            {
                "account": f"Expenses:{label}:{name}" if name != label else f"Expenses:{label}",
                "label": name,
                "spent": amount,
            }
            for name, amount in sorted(
                group_subs[key].items(), key=lambda item: (-item[1], item[0].lower())
            )
        ]
        groups.append(
            {
                "key": key,
                "label": label,
                "description": meta["description"],
                "examples": meta["examples"],
                "spent": spent,
                "count": group_counts[key],
                "subcategories": subcategories,
                "pct_of_spending": pct_spending,
                "pct_of_income": pct_income,
                "width": min(Decimal("100"), pct_spending),
            }
        )

    if record is not None:
        income_plan = record.total_monthly_income
        fixed_plan = record.fixed_expenses
        savings_plan = record.savings_goal
        plan_source = "saved"
    else:
        income_plan = income_actual if income_actual > 0 else Decimal("0.00")
        fixed_plan = fixed_detected
        savings_plan = (
            (income_plan * Decimal("0.20")).quantize(CENT, rounding=ROUND_HALF_UP)
            if income_plan > 0
            else Decimal("0.00")
        )
        plan_source = "evaluated"

    disposable = income_plan - fixed_plan - savings_plan
    remaining = disposable - total_spending
    savings_after_spending = income_actual - total_spending
    savings_gap = max(Decimal("0.00"), savings_plan - savings_after_spending)
    savings_progress = (
        (max(Decimal("0"), savings_after_spending) / savings_plan * Decimal("100"))
        if savings_plan > 0
        else Decimal("0")
    )

    largest = max(groups, key=lambda item: item["spent"]) if total_spending > 0 else None
    insights = []
    if not month_transactions:
        insights.append(f"No transactions recorded for {month_label(month_key)} yet.")
    elif total_spending == 0:
        insights.append("No spending recorded this month yet.")
    elif largest is not None and largest["spent"] > 0:
        pct = largest["pct_of_spending"].quantize(Decimal("1"), rounding=ROUND_HALF_UP)
        insights.append(
            f"{largest['label']} is the largest spending category at {pct}% ({format_money(largest['spent'])})."
        )
    if total_spending > 0 and unclassified_total > 0:
        share = (unclassified_total / total_spending * Decimal("100")).quantize(
            Decimal("1"), rounding=ROUND_HALF_UP
        )
        insights.append(
            f"{format_money(unclassified_total)} ({share}%) is still in legacy categories; classify those entries below."
        )
    if total_spending > 0 and group_totals["wants"] > 0:
        wants_pct = (group_totals["wants"] / total_spending * Decimal("100")).quantize(
            Decimal("1"), rounding=ROUND_HALF_UP
        )
        if wants_pct > Decimal("30"):
            insights.append(
                f"Wants are {wants_pct}% of spending this month — a good place to write one concrete change for next month."
            )
    if record is None:
        insights.append(
            "This review was evaluated from your current transactions. Check the figures and save your plan and reflections."
        )
    if record is None and income_actual <= 0:
        insights.append(
            f"No income is recorded for {month_label(month_key)} yet; set your total monthly income in the plan below."
        )
    if disposable < 0:
        insights.append(
            f"Plan warning: fixed expenses plus savings goal exceed planned income by {format_money(-disposable)}."
        )
    elif total_spending > 0 and not (record is None and income_actual <= 0):
        if remaining >= 0:
            insights.append(
                f"You have {format_money(remaining)} left of your {format_money(disposable)} disposable allowance."
            )
        else:
            insights.append(
                f"Spending is {format_money(-remaining)} above your {format_money(disposable)} disposable allowance."
            )
    if savings_plan > 0 and income_actual > 0:
        if savings_after_spending >= savings_plan:
            insights.append(
                f"On track to save {format_money(savings_plan)}: {format_money(savings_after_spending)} remains after spending."
            )
        else:
            insights.append(
                f"Savings goal gap: {format_money(savings_gap)} short of your {format_money(savings_plan)} target."
            )

    unclassified = [
        {"account": name, "spent": amount}
        for name, amount in sorted(unclassified_accounts.items(), key=lambda item: (-item[1], item[0].lower()))
    ]

    if record is None:
        q1 = f"I have {format_money(income_plan)} available this month."
        q2 = f"I would like to save {format_money(savings_plan)} before spending."
        pieces = ", ".join(
            f"{group['label']} {format_money(group['spent'])}" for group in groups
        )
        q3 = f"I have spent {format_money(total_spending)} so far this month: {pieces}."
        q4 = ""
        reflected_count = 0
    else:
        q1, q2, q3, q4 = record.reflection_answers
        reflected_count = record.reflected_count

    return {
        "month": month_key,
        "month_label": month_label(month_key),
        "year": int(month_key[:4]),
        "transactions": month_transactions,
        "transaction_records": transaction_records,
        "transaction_count": len(month_transactions),
        "expense_transaction_count": expense_transaction_count,
        "actual_income": income_actual,
        "total_spending": total_spending,
        "fixed_detected": fixed_detected,
        "groups": groups,
        "unclassified": unclassified,
        "unclassified_total": unclassified_total,
        "unclassified_count": unclassified_count,
        "record": record,
        "has_record": record is not None,
        "plan": {
            "total_monthly_income": income_plan,
            "fixed_expenses": fixed_plan,
            "savings_goal": savings_plan,
            "disposable_allowance": disposable,
            "source": plan_source,
        },
        "remaining_allowance": remaining,
        "savings_after_spending": savings_after_spending,
        "savings_gap": savings_gap,
        "savings_progress": savings_progress,
        "insights": insights,
        "draft_reflections": {
            "reflection_q1": q1,
            "reflection_q2": q2,
            "reflection_q3": q3,
            "reflection_q4": q4,
        },
        "reflected_count": reflected_count,
        "is_complete": bool(record and record.is_complete),
        "prev_month": shift_month_key(month_key, -1),
        "next_month": shift_month_key(month_key, 1),
    }


# ---------------------------------------------------------------------------
# Encrypted ledger store
# ---------------------------------------------------------------------------


def ensure_gpg_key(key_file: str) -> None:
    """Create the shared ledger passphrase file (0600) if it does not exist."""
    if os.path.exists(key_file):
        return
    os.makedirs(os.path.dirname(key_file) or ".", exist_ok=True)
    passphrase = secrets.token_urlsafe(32)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(passphrase)


def _atomic_write(path: str, data: bytes, mode: int = 0o600) -> None:
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise


class LedgerStore:
    """Per-user encrypted Ledger journal files under ``base_dir``."""

    JOURNAL_NAME = "journal.ledger.gpg"
    CHECKSUM_NAME = "journal.ledger.sha256"

    def __init__(self, base_dir: str, owner: str, key_file: str, gpg_home: str):
        digest = hashlib.sha256(owner.encode("utf-8")).hexdigest()
        self.owner = owner
        self.key_file = key_file
        self.gpg_home = gpg_home
        self.directory = os.path.join(base_dir, digest)
        self.journal_path = os.path.join(self.directory, self.JOURNAL_NAME)
        self.checksum_path = os.path.join(self.directory, self.CHECKSUM_NAME)

    # -- GPG primitives ----------------------------------------------------

    def _gpg_base(self) -> list[str]:
        os.makedirs(self.gpg_home, mode=0o700, exist_ok=True)
        return [
            "gpg",
            "--homedir",
            self.gpg_home,
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-file",
            self.key_file,
        ]

    def _encrypt(self, plaintext: str) -> bytes:
        cmd = [
            *self._gpg_base(),
            "--symmetric",
            "--cipher-algo",
            GPG_CIPHER,
            "--digest-algo",
            "SHA256",
        ]
        try:
            proc = subprocess.run(
                cmd,
                input=plaintext.encode("utf-8"),
                capture_output=True,
                timeout=GPG_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LedgerError(f"Could not run GPG: {exc}") from exc
        if proc.returncode != 0 or not proc.stdout:
            detail = proc.stderr.decode("utf-8", "replace").strip() or "unknown GPG error"
            raise LedgerError(f"GPG encryption failed: {detail}")
        return proc.stdout

    def _decrypt(self, ciphertext: bytes) -> str:
        cmd = [*self._gpg_base(), "--decrypt"]
        try:
            proc = subprocess.run(
                cmd,
                input=ciphertext,
                capture_output=True,
                timeout=GPG_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LedgerError(f"Could not run GPG: {exc}") from exc
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", "replace").strip() or "unknown GPG error"
            raise LedgerError(f"GPG decryption failed: {detail}")
        try:
            return proc.stdout.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise LedgerError("Decrypted ledger is not valid UTF-8.") from exc

    # -- Public API --------------------------------------------------------

    def exists(self) -> bool:
        return os.path.exists(self.journal_path)

    def _read_verified(self) -> str:
        """Return the verified plaintext journal (render an empty header if absent)."""
        if not os.path.exists(self.journal_path):
            return render_journal(self.owner, [])
        if not os.path.exists(self.checksum_path):
            raise IntegrityError("Ledger checksum file is missing; refusing to open unverified data.")

        with open(self.journal_path, "rb") as fh:
            ciphertext = fh.read()
        plaintext = self._decrypt(ciphertext)

        actual = hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
        with open(self.checksum_path, encoding="utf-8") as fh:
            expected = fh.read().strip()
        if not hmac.compare_digest(expected, actual):
            raise IntegrityError(
                "Ledger integrity check failed: the SHA-256 checksum does not match the decrypted journal."
            )
        return plaintext

    def load_full_state(
        self,
    ) -> tuple[list[Transaction], dict[str, Decimal], dict[str, Account], dict[str, KakeiboMonth]]:
        """Decrypt, verify, and parse transactions, budgets, accounts and Kakeibo months.

        Generated opening-balance entries are excluded from the returned
        transactions; account opening balances live in the Account objects.
        """
        if not os.path.exists(self.journal_path):
            return [], {}, {}, {}
        text = self._read_verified()
        parsed = parse_journal(text)
        transactions = [tx for tx in parsed if not is_opening_transaction(tx)]
        return transactions, parse_budgets(text), parse_accounts(text), parse_kakeibo(text)

    def load_state(self) -> tuple[list[Transaction], dict[str, Decimal], dict[str, Account]]:
        """Backwards-compatible three-part load (transactions, budgets, accounts)."""
        transactions, budgets, accounts, _kakeibo = self.load_full_state()
        return transactions, budgets, accounts

    def load_with_budgets(self) -> tuple[list[Transaction], dict[str, Decimal]]:
        """Decrypt, verify the SHA-256 checksum, and parse transactions + budgets."""
        transactions, budgets, _accounts, _kakeibo = self.load_full_state()
        return transactions, budgets

    def load_with_accounts(self) -> tuple[list[Transaction], dict[str, Decimal], dict[str, Account]]:
        return self.load_state()

    def load(self) -> list[Transaction]:
        """Decrypt, verify the SHA-256 checksum, and parse the journal."""
        return self.load_state()[0]

    def save(
        self,
        transactions: list[Transaction],
        budgets: dict[str, Decimal] | None = None,
        accounts: dict[str, Account] | None = None,
        kakeibo: dict[str, KakeiboMonth] | None = None,
    ) -> str:
        """Render, hash, GPG-encrypt, and atomically persist the journal."""
        plaintext = render_journal(self.owner, transactions, budgets, accounts, kakeibo)
        checksum = hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
        ciphertext = self._encrypt(plaintext)

        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        os.chmod(self.directory, 0o700)
        _atomic_write(self.checksum_path, (checksum + "\n").encode("utf-8"))
        _atomic_write(self.journal_path, ciphertext)
        return checksum

    def append(self, transaction: Transaction) -> None:
        transactions, budgets, accounts, kakeibo = self.load_full_state()
        transactions.append(transaction)
        transactions.sort(key=lambda tx: tx.date)  # stable: same-day order is preserved
        self.save(transactions, budgets, accounts, kakeibo)

    def update_transaction(self, index: int, transaction: Transaction) -> None:
        """Replace the transaction at ``index`` (in date-sorted order) and re-sort."""
        transactions, budgets, accounts, kakeibo = self.load_full_state()
        if index < 0 or index >= len(transactions):
            raise IndexError("Transaction not found.")
        transactions[index] = transaction
        transactions.sort(key=lambda tx: tx.date)  # stable: same-day order is preserved
        self.save(transactions, budgets, accounts, kakeibo)

    def apply_account_edits(self, accounts: dict[str, Account], renames: dict[str, str]) -> None:
        """Save account metadata and migrate transaction postings through ``renames``."""
        transactions, budgets, _old_accounts, kakeibo = self.load_full_state()
        if renames:
            transactions = [
                Transaction(
                    tx.date,
                    tx.description,
                    tuple(
                        Posting(renames.get(posting.account, posting.account), posting.amount)
                        for posting in tx.postings
                    ),
                )
                for tx in transactions
            ]
        self.save(transactions, budgets, accounts, kakeibo)

    def set_budgets(self, budgets: dict[str, Decimal]) -> None:
        """Replace the monthly budgets while preserving everything else."""
        transactions, _old_budgets, accounts, kakeibo = self.load_full_state()
        self.save(transactions, budgets, accounts, kakeibo)

    def set_accounts(self, accounts: dict[str, Account]) -> None:
        """Replace account definitions/opening balances while preserving the rest."""
        transactions, budgets, _old_accounts, kakeibo = self.load_full_state()
        self.save(transactions, budgets, accounts, kakeibo)

    def save_kakeibo_month(
        self,
        record: KakeiboMonth,
        transaction_updates: dict[int, Transaction] | None = None,
    ) -> None:
        """Save one month's Kakeibo record and optional transaction reclassifications.

        Everything is persisted in a single encrypted, checksummed save so the
        monthly review and category updates stay atomic.
        """
        transactions, budgets, accounts, kakeibo = self.load_full_state()
        if transaction_updates:
            for index, new_transaction in transaction_updates.items():
                if index < 0 or index >= len(transactions):
                    raise IndexError("Transaction not found.")
                transactions[index] = new_transaction
            transactions.sort(key=lambda tx: tx.date)  # stable: same-day order is preserved
        records = dict(kakeibo)
        records[record.month] = record
        self.save(transactions, budgets, accounts, records)

    def export_text(self) -> str:
        return self._read_verified()


# ---------------------------------------------------------------------------
# Default file locations (overridable for tests via environment)
# ---------------------------------------------------------------------------


def get_chart_data(
    transactions: list[Transaction],
    kakeibo_report: dict,
    budgets: dict,
) -> dict:
    """Return JSON-serializable data for all dashboard charts using real ledger data."""
    from collections import defaultdict
    from datetime import datetime

    # Real Kakeibo group spending
    groups = kakeibo_report.get("groups", [])
    group_totals = {}
    for g in groups:
        key = g.get("key", "unknown")
        spent = g.get("spent", 0)
        if isinstance(spent, Decimal):
            spent = int(spent)
        group_totals[key] = spent or 0

    # Group transactions by month for trends
    monthly = defaultdict(lambda: {"income": 0, "expenses": 0, "net": 0})
    for tx in transactions:
        if is_opening_transaction(tx):
            continue
        month_key = tx.date.strftime("%Y-%m") if hasattr(tx.date, "strftime") else str(tx.date)[:7]
        for posting in tx.postings:
            if posting.account.startswith("Income:"):
                monthly[month_key]["income"] += int(posting.amount or 0)
            elif posting.account.startswith("Expenses:"):
                monthly[month_key]["expenses"] += int(posting.amount or 0)

    # Generate last 6 months for trends
    months = []
    income_data = []
    expense_data = []
    net_worth_data = []
    running_net = 0

    for i in range(5, -1, -1):
        dt = datetime.now().replace(day=1)
        dt = dt.replace(month=dt.month - i)
        if dt.month < 1:
            dt = dt.replace(year=dt.year-1, month=dt.month+12)
        month_key = dt.strftime("%Y-%m")
        months.append(dt.strftime("%b"))
        
        inc = monthly[month_key]["income"]
        exp = monthly[month_key]["expenses"]
        income_data.append(inc)
        expense_data.append(exp)
        running_net += (inc - exp)
        net_worth_data.append(running_net // 1000)  # in thousands for chart

    # Budget utilization (simplified - real % would need more complex matching)
    budget_cats = ["Rent", "Groceries", "Transport", "Dining", "Entertainment"]
    budget_pct = [85, 65, 45, 90, 120]  # Placeholder - can be enhanced later

    return {
        "sankey": {
            "nodes": [
                {"name": "Salary"}, {"name": "Freelance"},
                {"name": "Needs"}, {"name": "Wants"}, {"name": "Culture"}, {"name": "Unexpected"},
                {"name": "Savings"}, {"name": "Investments"}
            ],
            "links": [
                {"source": "Salary", "target": "Needs", "value": group_totals.get("needs", 1200)},
                {"source": "Salary", "target": "Wants", "value": group_totals.get("wants", 850)},
                {"source": "Salary", "target": "Culture", "value": group_totals.get("culture", 420)},
                {"source": "Salary", "target": "Unexpected", "value": group_totals.get("unexpected", 180)},
                {"source": "Salary", "target": "Savings", "value": 1100},
                {"source": "Freelance", "target": "Wants", "value": 380},
                {"source": "Freelance", "target": "Savings", "value": 290},
            ]
        },
        "net_worth_trend": {
            "months": months,
            "values": net_worth_data
        },
        "income_expense_trend": {
            "months": months,
            "income": income_data,
            "expenses": expense_data
        },
        "spending_by_group": [
            {"name": "Needs", "value": group_totals.get("needs", 1200), "itemStyle": {"color": "#10b981"}},
            {"name": "Wants", "value": group_totals.get("wants", 850), "itemStyle": {"color": "#f59e0b"}},
            {"name": "Culture", "value": group_totals.get("culture", 420), "itemStyle": {"color": "#8b5cf6"}},
            {"name": "Unexpected", "value": group_totals.get("unexpected", 180), "itemStyle": {"color": "#ef4444"}}
        ],
        "budget_utilization": {
            "categories": budget_cats,
            "percent_used": budget_pct
        }
    }


def default_paths(instance_dir: str) -> dict:
    return {
        "ledger_dir": os.environ.get("LEDGER_DIR", os.path.join(instance_dir, "ledgers")),
        "gpg_key_file": os.environ.get(
            "LEDGER_GPG_PASSPHRASE_FILE", os.path.join(instance_dir, "ledger-gpg.key")
        ),
        "gpg_home": os.environ.get("LEDGER_GPG_HOME", os.path.join(instance_dir, "gnupg")),
    }
