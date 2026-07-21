import tomllib
from pathlib import Path

from typer.testing import CliRunner

from nas_governance.nas.cli import nas_app


def test_distribution_name_and_console_script() -> None:
    project_root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((project_root / "pyproject.toml").read_text())[
        "project"
    ]

    assert project["name"] == "NAS-GovernanceAgent"
    assert project["scripts"] == {"nga": "nas_governance.nas.cli:main"}


def test_published_cli_only_exposes_nas_governance_commands() -> None:
    result = CliRunner().invoke(nas_app, ["--help"])

    assert result.exit_code == 0, result.output
    registered_commands = {
        command.name
        for command in nas_app.registered_commands
    }
    expected_commands = {
        "init",
        "scan",
        "fingerprint",
        "extract-text",
        "detect-duplicates",
        "generate-plan",
        "report",
        "analyze",
        "approve-plan",
        "execute-plan",
        "rollback-plan",
        "search",
        "verify-audit",
    }
    assert registered_commands == expected_commands
    for command in expected_commands:
        assert command in result.output

    assert registered_commands.isdisjoint(
        {"read", "list", "shell", "tools", "tool"}
    )


def test_removed_generic_agent_commands_are_rejected() -> None:
    runner = CliRunner()

    for command in ("read", "list", "shell", "tools", "tool"):
        result = runner.invoke(nas_app, [command])
        assert result.exit_code != 0
        assert "No such command" in result.output
