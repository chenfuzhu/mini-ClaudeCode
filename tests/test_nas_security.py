from nas_governance.nas.security import (
    chained_digest,
    classify_sensitivity,
    current_integrity_settings,
    redact_text,
    sanitize_csv_cell,
)


def test_redact_text_removes_direct_identifiers_and_credentials() -> None:
    result = redact_text(
        "联系 test@example.com 或 13800138000，"
        "api_key=super-secret-token-123"
    )

    assert "test@example.com" not in result.text
    assert "13800138000" not in result.text
    assert "super-secret-token-123" not in result.text
    assert result.redaction_count == 3


def test_classify_sensitivity_is_conservative() -> None:
    assert classify_sensitivity("公开产品手册") == "internal"
    assert classify_sensitivity("客户合同报价") == "confidential"
    assert classify_sensitivity("员工身份证信息") == "restricted"


def test_sanitize_csv_cell_neutralizes_formula() -> None:
    assert sanitize_csv_cell("=1+1") == "'=1+1"
    assert sanitize_csv_cell("normal.txt") == "normal.txt"


def test_chained_digest_depends_on_history_and_optional_key(monkeypatch) -> None:
    monkeypatch.delenv("NAS_GOVERNANCE_AUDIT_HMAC_KEY", raising=False)
    monkeypatch.delenv("NAS_GOVERNANCE_AUDIT_HMAC_KEY_ID", raising=False)
    payload = {"event": "scan", "count": 2}
    first = chained_digest(payload)
    second = chained_digest(payload, previous_digest=first)
    signed = chained_digest(payload, key="test-key")

    assert first != second
    assert signed != first


def test_integrity_settings_use_namespaced_key(monkeypatch) -> None:
    monkeypatch.setenv("NAS_GOVERNANCE_AUDIT_HMAC_KEY", "governance-key")
    monkeypatch.setenv("NAS_GOVERNANCE_AUDIT_HMAC_KEY_ID", "governance-key-id")
    expected_settings = (
        2,
        "governance-key",
        "governance-key-id",
    )

    assert current_integrity_settings() == expected_settings
    assert chained_digest({"event": "signed"}) != chained_digest(
        {"event": "signed"},
        use_environment_key=False,
    )
