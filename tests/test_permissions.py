from pathlib import Path

from mcc.runtime.permissions import (
    PermissionDecision,
    PermissionPolicy,
)


def test_read_file_is_allowed() -> None:
    policy = PermissionPolicy()

    decision = policy.evaluate(
        tool_name="read_file",
        arguments={"path": "README.md"},
    )

    assert decision == PermissionDecision.ALLOW


def test_list_files_is_allowed() -> None:
    policy = PermissionPolicy()

    decision = policy.evaluate(
        tool_name="list_files",
        arguments={"root": "."},
    )

    assert decision == PermissionDecision.ALLOW


def test_safe_shell_requires_approval() -> None:
    policy = PermissionPolicy()

    decision = policy.evaluate(
        tool_name="shell",
        arguments={"command": "pwd"},
    )

    assert decision == PermissionDecision.ASK


def test_dangerous_shell_is_denied() -> None:
    policy = PermissionPolicy()

    decision = policy.evaluate(
        tool_name="shell",
        arguments={"command": "rm -rf test"},
    )

    assert decision == PermissionDecision.DENY


def test_workspace_write_requires_approval(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    policy = PermissionPolicy()

    decision = policy.evaluate(
        tool_name="write_file",
        arguments={"path": "hello.txt", "content": "hello"},
    )

    assert decision == PermissionDecision.ASK


def test_outside_workspace_write_is_denied(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    policy = PermissionPolicy()

    decision = policy.evaluate(
        tool_name="write_file",
        arguments={"path": "../outside.txt", "content": "danger"},
    )

    assert decision == PermissionDecision.DENY


def test_unknown_tool_is_denied() -> None:
    policy = PermissionPolicy()

    decision = policy.evaluate(
        tool_name="unknown_tool",
        arguments={},
    )

    assert decision == PermissionDecision.DENY