import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

SensitivityLevel = Literal["public", "internal", "confidential", "restricted"]

CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
RESTRICTED_KEYWORDS = {
    "身份证",
    "护照",
    "银行卡",
    "薪资",
    "工资",
    "人事档案",
    "密码",
    "密钥",
    "secret",
    "password",
    "private key",
}
CONFIDENTIAL_KEYWORDS = {
    "合同",
    "报价",
    "客户名单",
    "财务",
    "预算",
    "审计",
    "confidential",
}

AUDIT_HMAC_KEY_ENV = "NAS_GOVERNANCE_AUDIT_HMAC_KEY"
AUDIT_HMAC_KEY_ID_ENV = "NAS_GOVERNANCE_AUDIT_HMAC_KEY_ID"

_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "email",
        re.compile(r"(?<![\w.-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ),
    (
        "phone",
        re.compile(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)"),
    ),
    (
        "national_id",
        re.compile(r"(?<!\d)\d{6}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
    ),
    (
        "credential",
        re.compile(
            r"(?i)(?:api[_ -]?key|access[_ -]?token|secret|password)"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9_./+\-=]{8,}"
        ),
    ),
    (
        "account_number",
        re.compile(r"(?<!\d)\d{12,19}(?!\d)"),
    ),
)


@dataclass(frozen=True)
class RedactionResult:
    text: str
    redaction_count: int
    categories: tuple[str, ...]


def redact_text(value: str) -> RedactionResult:
    """Redact common credentials and direct personal identifiers."""
    text = value
    categories: list[str] = []
    count = 0
    for category, pattern in _REDACTION_PATTERNS:
        text, matches = pattern.subn(f"[REDACTED_{category.upper()}]", text)
        if matches:
            count += matches
            categories.append(category)
    return RedactionResult(
        text=text,
        redaction_count=count,
        categories=tuple(categories),
    )


def classify_sensitivity(*values: str) -> SensitivityLevel:
    combined = " ".join(values).lower()
    redaction = redact_text(combined)
    if redaction.redaction_count or any(
        keyword in combined for keyword in RESTRICTED_KEYWORDS
    ):
        return "restricted"
    if any(keyword in combined for keyword in CONFIDENTIAL_KEYWORDS):
        return "confidential"
    return "internal"


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formulas while preserving machine readability."""
    if not isinstance(value, str) or not value:
        return value
    if value.startswith(CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


def restore_csv_cell(value: str) -> str:
    if (
        len(value) >= 2
        and value[0] == "'"
        and value[1] in CSV_FORMULA_PREFIXES
    ):
        return value[1:]
    return value


def ensure_private_directory(
    path: Path,
    *,
    enforce_existing: bool = True,
) -> None:
    existed = path.exists()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if existed and not enforce_existing:
        return
    try:
        path.chmod(0o700)
    except OSError:
        # Some NAS filesystems do not expose POSIX mode changes.
        pass


def ensure_private_file(path: Path) -> None:
    if not path.exists():
        return
    try:
        path.chmod(0o600)
    except OSError:
        pass


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def current_integrity_settings() -> tuple[int, str | None, str]:
    key, configured_key_id = environment_integrity_key()
    if not key:
        return 1, None, ""
    key_id = configured_key_id or hashlib.sha256(
        key.encode("utf-8")
    ).hexdigest()[:12]
    return 2, key, key_id


def environment_integrity_key() -> tuple[str | None, str | None]:
    """Resolve NAS-GovernanceAgent audit-integrity settings."""
    return (
        os.environ.get(AUDIT_HMAC_KEY_ENV),
        os.environ.get(AUDIT_HMAC_KEY_ID_ENV),
    )


def chained_digest(
    payload: dict[str, Any],
    previous_digest: str = "",
    key: str | bytes | None = None,
    *,
    use_environment_key: bool = True,
) -> str:
    """Create a tamper-evident digest linked to the previous audit record."""
    message = f"{previous_digest}\n{canonical_json(payload)}".encode("utf-8")
    resolved_key = key
    if resolved_key is None and use_environment_key:
        resolved_key, _ = environment_integrity_key()
    if resolved_key:
        key_bytes = (
            resolved_key.encode("utf-8")
            if isinstance(resolved_key, str)
            else resolved_key
        )
        return hmac.new(key_bytes, message, hashlib.sha256).hexdigest()
    return hashlib.sha256(message).hexdigest()
