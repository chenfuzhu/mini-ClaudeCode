import typer
from rich.console import Console

from mcc.models.providers import qwen37_plus_adapter
from mcc.nas.config import NasConfig
from mcc.nas.duplicates import detect_duplicates
from mcc.nas.fingerprint import fingerprint_scan
from mcc.nas.governance import (
    approve_plan_from_csv,
    execute_plan,
    generate_rollback_plan,
)
from mcc.nas.pipeline import analyze_workspace
from mcc.nas.planner import generate_migration_plan
from mcc.nas.reports import generate_reports
from mcc.nas.scanner import scan_workspace
from mcc.nas.search import search_documents
from mcc.nas.text_extract import extract_text_for_scan


nas_app = typer.Typer(
    help="Linux NAS document governance commands.",
    no_args_is_help=True,
)
console = Console()


def build_config(
    workspace: str,
    raw_import_dir: str = "00_raw_import",
) -> NasConfig:
    return NasConfig.from_workspace(
        workspace=workspace,
        raw_import_dir=raw_import_dir,
    )


RAW_IMPORT_OPTION = typer.Option(
    "00_raw_import",
    "--raw-import-dir",
    help="Raw import directory. Absolute paths are allowed for mounted NAS sources.",
)


@nas_app.command("init")
def init_workspace(
    workspace: str = typer.Option(
        ...,
        "--workspace",
        "-w",
        help="NAS governance workspace path.",
    ),
) -> None:
    """Create the recommended NAS governance directory layout."""
    config = build_config(workspace)
    config.ensure_workspace_dirs()
    config.ensure_output_dirs()
    console.print(f"[green]Initialized NAS workspace:[/green] {config.workspace}")


@nas_app.command("scan")
def scan_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    raw_import_dir: str = RAW_IMPORT_OPTION,
) -> None:
    """Read-only scan of the raw import directory."""
    summary = scan_workspace(build_config(workspace, raw_import_dir))
    console.print(
        f"[green]Scan complete[/green] "
        f"run={summary.scan_run_id} files={summary.files_scanned} "
        f"errors={summary.errors}"
    )


@nas_app.command("fingerprint")
def fingerprint_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    raw_import_dir: str = RAW_IMPORT_OPTION,
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
) -> None:
    """Compute SHA-256 fingerprints for scanned files."""
    summary = fingerprint_scan(build_config(workspace, raw_import_dir), scan_run_id)
    console.print(
        f"[green]Fingerprint complete[/green] "
        f"run={summary.scan_run_id} processed={summary.processed} "
        f"errors={summary.errors}"
    )


@nas_app.command("extract-text")
def extract_text_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    raw_import_dir: str = RAW_IMPORT_OPTION,
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
) -> None:
    """Extract text from supported Office, PDF, and text documents."""
    summary = extract_text_for_scan(build_config(workspace, raw_import_dir), scan_run_id)
    console.print(
        f"[green]Text extraction complete[/green] "
        f"run={summary.scan_run_id} processed={summary.processed} "
        f"unsupported={summary.unsupported} errors={summary.errors}"
    )


@nas_app.command("detect-duplicates")
def detect_duplicates_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    raw_import_dir: str = RAW_IMPORT_OPTION,
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
) -> None:
    """Detect exact and suspected duplicate files."""
    summary = detect_duplicates(build_config(workspace, raw_import_dir), scan_run_id)
    console.print(
        f"[green]Duplicate detection complete[/green] "
        f"run={summary.scan_run_id} exact={summary.exact_groups} "
        f"suspected={summary.suspected_groups}"
    )


@nas_app.command("generate-plan")
def generate_plan_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    raw_import_dir: str = RAW_IMPORT_OPTION,
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
    use_llm: bool = typer.Option(
        False,
        "--use-llm",
        help="Use qwen3.7-plus to enhance classification and naming.",
    ),
    llm_batch_size: int = typer.Option(
        8,
        "--llm-batch-size",
        min=1,
        max=50,
        help="Number of files per LLM classification request.",
    ),
    llm_max_files: int | None = typer.Option(
        None,
        "--llm-max-files",
        min=1,
        help="Maximum number of files to send to the LLM.",
    ),
    no_llm_cache: bool = typer.Option(
        False,
        "--no-llm-cache",
        help="Disable SQLite cache for LLM classification results.",
    ),
) -> None:
    """Generate dry-run naming and migration proposals."""
    summary = generate_migration_plan(
        build_config(workspace, raw_import_dir),
        scan_run_id,
        model=qwen37_plus_adapter() if use_llm else None,
        llm_batch_size=llm_batch_size,
        llm_max_files=llm_max_files,
        use_llm_cache=not no_llm_cache,
    )
    console.print(
        f"[green]Plan generated[/green] "
        f"run={summary.scan_run_id} proposals={summary.proposals} "
        f"needs_review={summary.needs_review}"
    )


@nas_app.command("report")
def report_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    raw_import_dir: str = RAW_IMPORT_OPTION,
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
) -> None:
    """Write Markdown, CSV, and JSON governance reports."""
    summary = generate_reports(build_config(workspace, raw_import_dir), scan_run_id)
    console.print(f"[green]Reports generated[/green] run={summary.scan_run_id}")
    for path in summary.report_paths:
        console.print(path)


@nas_app.command("analyze")
def analyze_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    raw_import_dir: str = RAW_IMPORT_OPTION,
    use_llm: bool = typer.Option(
        False,
        "--use-llm",
        help="Use qwen3.7-plus to enhance classification and naming.",
    ),
    llm_batch_size: int = typer.Option(
        8,
        "--llm-batch-size",
        min=1,
        max=50,
        help="Number of files per LLM classification request.",
    ),
    llm_max_files: int | None = typer.Option(
        None,
        "--llm-max-files",
        min=1,
        help="Maximum number of files to send to the LLM.",
    ),
    no_llm_cache: bool = typer.Option(
        False,
        "--no-llm-cache",
        help="Disable SQLite cache for LLM classification results.",
    ),
) -> None:
    """Run the full read-only Phase 1 pipeline."""
    summary = analyze_workspace(
        build_config(workspace, raw_import_dir),
        model=qwen37_plus_adapter() if use_llm else None,
        llm_batch_size=llm_batch_size,
        llm_max_files=llm_max_files,
        use_llm_cache=not no_llm_cache,
    )
    console.print(
        f"[green]Analysis complete[/green] "
        f"run={summary.scan.scan_run_id} files={summary.scan.files_scanned} "
        f"reports={len(summary.report_paths)}"
    )
    for path in summary.report_paths:
        console.print(path)


@nas_app.command("approve-plan")
def approve_plan_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    plan_csv: str = typer.Option(
        "03_proposals/migration_plan.csv",
        "--plan-csv",
        help="Reviewed migration plan CSV inside the workspace.",
    ),
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
) -> None:
    """Import human-reviewed proposal statuses from CSV."""
    summary = approve_plan_from_csv(
        config=build_config(workspace),
        plan_csv=plan_csv,
        scan_run_id=scan_run_id,
    )
    console.print(
        f"[green]Plan approvals imported[/green] "
        f"run={summary.scan_run_id} updated={summary.updated} "
        f"skipped={summary.skipped}"
    )


@nas_app.command("execute-plan")
def execute_plan_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    apply_changes: bool = typer.Option(
        False,
        "--apply",
        help="Actually copy approved files into 10_managed_library.",
    ),
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
) -> None:
    """Dry-run approved proposals, or copy them with explicit --apply."""
    summary = execute_plan(
        config=build_config(workspace),
        apply=apply_changes,
        scan_run_id=scan_run_id,
    )
    console.print(
        f"[green]Plan execution complete[/green] "
        f"execution={summary.execution_id} mode={summary.mode} "
        f"processed={summary.processed} failed={summary.failed}"
    )
    console.print(summary.report_path)
    console.print(summary.backup_manifest_path)


@nas_app.command("rollback-plan")
def rollback_plan_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    execution_id: int = typer.Option(..., "--execution-id"),
) -> None:
    """Generate a manual rollback plan for a previous execution."""
    summary = generate_rollback_plan(
        config=build_config(workspace),
        execution_id=execution_id,
    )
    console.print(
        f"[green]Rollback plan generated[/green] "
        f"execution={summary.execution_id} items={summary.items}"
    )
    console.print(summary.rollback_plan_path)


@nas_app.command("search")
def search_cmd(
    query: str = typer.Argument(..., help="Keyword query."),
    workspace: str = typer.Option(..., "--workspace", "-w"),
    limit: int = typer.Option(10, "--limit", min=1, max=50),
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
) -> None:
    """Search the local SQLite inventory and extracted summaries."""
    results = search_documents(
        config=build_config(workspace),
        query=query,
        limit=limit,
        scan_run_id=scan_run_id,
    )
    for result in results:
        console.print(
            f"[bold]{result.relative_path}[/bold] "
            f"score={result.score}"
        )
        if result.target_path:
            console.print(f"[dim]target:[/dim] {result.target_path}")
        if result.summary:
            console.print(result.summary)
