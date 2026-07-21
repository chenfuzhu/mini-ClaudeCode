import json
from dataclasses import asdict, is_dataclass
from typing import Any

import typer
from pydantic import BaseModel
from rich.console import Console
from rich.syntax import Syntax

from mcc.nas.cli import nas_app
from mcc.runtime.executor import ToolExecutor
from mcc.runtime.permissions import PermissionPolicy
from mcc.runtime.types import ToolCall
from mcc.tools.list_files import list_files
from mcc.tools.read_file import read_file
from mcc.tools.registry import create_default_registry
from mcc.tools.shell import run_shell
from mcc.utils.diff import build_file_diff
from mcc.utils.tree import build_file_tree

app = typer.Typer(
    help="NAS Document Governance Agent command line interface.",
    no_args_is_help=True,
    )
app.add_typer(nas_app, name="nas")
console = Console()
registry = create_default_registry()
def ask_for_approval(call: ToolCall) -> bool:
    console.print(
        f"[bold yellow]Tool approval required:[/bold yellow] "
        f"{call.name}"
    )

    if call.name == "write_file":
        path = str(call.arguments.get("path", ""))
        content = str(call.arguments.get("content", ""))

        try:
            diff_text = build_file_diff(
                path=path,
                new_content=content,
            )
        except Exception as exc:
            console.print(
                f"[bold red]无法生成 Diff:[/bold red] {exc}"
            )
            return False

        console.print(
            Syntax(
                diff_text,
                "diff",
                line_numbers=False,
                word_wrap=False,
            )
        )
    else:
        console.print(call.arguments)

    return typer.confirm("Allow this tool call?")
executor = ToolExecutor(
    registry=registry,
    permission_policy=PermissionPolicy(),
    approval_handler=ask_for_approval,
)

@app.callback()
def root():
    """Mini Claude-code command group."""
    pass


@app.command()
def read(path: str):
    """Read a text file and print its content."""
    try:
        content = read_file(path)
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    console.print(content)


@app.command("list")
def list_cmd(
    root: str = typer.Argument(".", help="Directory to scan."),
    max_depth: int = typer.Option(3, "--max-depth", "-d", help="Max depth to scan."),
    tree: bool = typer.Option(False, "--tree", "-t", help="Show files as a tree."),
):
    """List files in a directory."""
    try:
        files = list_files(root=root, max_depth=max_depth)
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if tree:
        file_tree = build_file_tree(files, root_label=root)
        console.print(file_tree)
        return

    for file in files:
        console.print(file)


@app.command()
def shell(
    command: str = typer.Argument(..., help="Shell command to run."),
    timeout: int = typer.Option(30, "--timeout", help="Command timeout in seconds."),
):
    """Run an explicit operator-provided shell command (not sandboxed)."""
    try:
        result = run_shell(command=command, timeout=timeout)
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    console.print(f"[bold]$ {result.command}[/bold]")
    console.print(f"[dim]return_code={result.return_code}[/dim]") 

    if result.stdout:
        console.print("[bold green]stdout:[/bold green]")
        console.print(result.stdout)

    if result.stderr:
        console.print("[bold red]stderr:[/bold red]")
        console.print(result.stderr)

    raise typer.Exit(code=result.return_code)

@app.command("tools")
def tools_cmd(
    as_json: bool = typer.Option(
        False,
        "--json",
        help="Show model-facing tool schemas as JSON.",
    ),
) -> None:
    """List registered tools."""
    if as_json:
        console.print_json(
            data=registry.as_model_tools(),
        )
        return

    for tool in registry.list_tools():
        console.print(
            f"[bold]{tool.name}[/bold] - {tool.description}"
        )


@app.command("tool")
def tool_cmd(
    name: str = typer.Argument(..., help="Tool name to run."),
    args_json: str = typer.Argument("{}", help="Tool args as JSON string."),
) -> None:
    """Run a registered tool by name."""
    try:
        args = json.loads(args_json)
    except json.JSONDecodeError as exc:
        console.print(f"[bold red]Invalid JSON:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if not isinstance(args, dict):
        console.print(
            "[bold red]Error:[/bold red] "
            "Tool args must be a JSON object."
        )
        raise typer.Exit(code=1)

    try:
        call = ToolCall(
            call_id="cli-tool-call",
            name=name,
            arguments=args,
        )

        result = executor.execute(call)
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1)

    _print_tool_result(result)

    if result.status != "success":
        raise typer.Exit(code=1)


def _print_tool_result(result: Any) -> None:
    """Print tool results in a terminal-friendly format."""
    if isinstance(result, BaseModel):
        console.print_json(data=result.model_dump())
        return

    if is_dataclass(result) and not isinstance(result, type):
        console.print_json(data=asdict(result))
        return

    if isinstance(result, list):
        for item in result:
            console.print(item)
        return

    if isinstance(result, dict):
        console.print_json(data=result)
        return

    console.print(str(result))


def main():
    app()

if __name__ == "__main__":
    main()
