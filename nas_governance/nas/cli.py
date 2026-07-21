import typer
from rich.console import Console

from nas_governance.models.providers import qwen37_plus_adapter
from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect, verify_audit_chain
from nas_governance.nas.duplicates import detect_duplicates
from nas_governance.nas.fingerprint import fingerprint_scan
from nas_governance.nas.governance import (
    approve_plan_from_csv,
    execute_plan,
    generate_rollback_plan,
)
from nas_governance.nas.pipeline import analyze_workspace
from nas_governance.nas.planner import generate_migration_plan
from nas_governance.nas.reports import generate_reports
from nas_governance.nas.scanner import scan_workspace
from nas_governance.nas.search import search_documents
from nas_governance.nas.text_extract import extract_text_for_scan
from nas_governance.nas.versioned_plans import verify_plan_review_chain

nas_app = typer.Typer(
    help="NAS-GovernanceAgent commands.",
    no_args_is_help=True,
)
console = Console()


def build_config(
    workspace: str,
    raw_import_dir: str = "00_raw_import",
    max_scan_error_rate: float = 0.01,
    max_fingerprint_error_rate: float = 0.0,
    max_text_extract_error_rate: float = 0.05,
) -> NasConfig:
    return NasConfig.from_workspace(
        workspace=workspace,
        raw_import_dir=raw_import_dir,
        max_scan_error_rate=max_scan_error_rate,
        max_fingerprint_error_rate=max_fingerprint_error_rate,
        max_text_extract_error_rate=max_text_extract_error_rate,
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
    if summary.errors:
        raise typer.Exit(code=2)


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
    if summary.errors:
        raise typer.Exit(code=2)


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
    if summary.errors:
        raise typer.Exit(code=2)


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
        help="Bypass cache reads and refresh stored LLM classifications.",
    ),
    allow_external_llm: bool = typer.Option(
        False,
        "--allow-external-llm",
        help="Confirm that redacted document metadata may be sent externally.",
    ),
    allow_restricted_llm: bool = typer.Option(
        False,
        "--allow-restricted-llm",
        help="Also allow restricted documents to be sent after redaction.",
    ),
) -> None:
    """Generate dry-run naming and migration proposals."""
    validate_llm_consent(
        use_llm=use_llm,
        allow_external_llm=allow_external_llm,
        allow_restricted_llm=allow_restricted_llm,
    )
    summary = generate_migration_plan(
        build_config(workspace, raw_import_dir),
        scan_run_id,
        model=qwen37_plus_adapter() if use_llm else None,
        llm_batch_size=llm_batch_size,
        llm_max_files=llm_max_files,
        use_llm_cache=not no_llm_cache,
        allow_external_llm=allow_external_llm,
        allow_restricted_llm=allow_restricted_llm,
    )
    console.print(
        f"[green]Plan generated[/green] "
        f"run={summary.scan_run_id} proposals={summary.proposals} "
        f"needs_review={summary.needs_review} "
        f"plan={summary.plan_id} version={summary.plan_version}"
    )
    if not summary.quality_gate.passed:
        console.print(
            "[bold red]Quality gate blocked apply:[/bold red] "
            + "; ".join(summary.quality_gate.failure_messages)
        )
    if not summary.quality_gate.passed or summary.llm_failures:
        raise typer.Exit(code=2)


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
        help="Bypass cache reads and refresh stored LLM classifications.",
    ),
    allow_external_llm: bool = typer.Option(
        False,
        "--allow-external-llm",
        help="Confirm that redacted document metadata may be sent externally.",
    ),
    allow_restricted_llm: bool = typer.Option(
        False,
        "--allow-restricted-llm",
        help="Also allow restricted documents to be sent after redaction.",
    ),
    max_scan_error_rate: float = typer.Option(
        0.01,
        "--max-scan-error-rate",
        min=0.0,
        max=1.0,
    ),
    max_fingerprint_error_rate: float = typer.Option(
        0.0,
        "--max-fingerprint-error-rate",
        min=0.0,
        max=1.0,
    ),
    max_text_extract_error_rate: float = typer.Option(
        0.05,
        "--max-text-extract-error-rate",
        min=0.0,
        max=1.0,
    ),
) -> None:
    """Run the complete read-only NAS inventory and planning pipeline."""
    validate_llm_consent(
        use_llm=use_llm,
        allow_external_llm=allow_external_llm,
        allow_restricted_llm=allow_restricted_llm,
    )
    summary = analyze_workspace(
        build_config(
            workspace,
            raw_import_dir,
            max_scan_error_rate=max_scan_error_rate,
            max_fingerprint_error_rate=max_fingerprint_error_rate,
            max_text_extract_error_rate=max_text_extract_error_rate,
        ),
        model=qwen37_plus_adapter() if use_llm else None,
        llm_batch_size=llm_batch_size,
        llm_max_files=llm_max_files,
        use_llm_cache=not no_llm_cache,
        allow_external_llm=allow_external_llm,
        allow_restricted_llm=allow_restricted_llm,
    )
    console.print(
        f"[green]Analysis complete[/green] "
        f"run={summary.scan.scan_run_id} files={summary.scan.files_scanned} "
        f"reports={len(summary.report_paths)}"
    )
    for path in summary.report_paths:
        console.print(path)
    if not summary.quality_gate.passed:
        console.print(
            "[bold red]Quality gate blocked apply:[/bold red] "
            + "; ".join(summary.quality_gate.failure_messages)
        )
    if not summary.quality_gate.passed or summary.plan.llm_failures:
        raise typer.Exit(code=2)


@nas_app.command("approve-plan")
def approve_plan_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    plan_csv: str = typer.Option(
        "03_proposals/migration_plan.csv",
        "--plan-csv",
        help="Reviewed migration plan CSV inside the workspace.",
    ),
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
    reviewer: str = typer.Option(
        ...,
        "--reviewer",
        help="Human reviewer identity recorded in the append-only review log.",
    ),
) -> None:
    """Import human-reviewed proposal statuses from CSV."""
    summary = approve_plan_from_csv(
        config=build_config(workspace),
        plan_csv=plan_csv,
        scan_run_id=scan_run_id,
        reviewer=reviewer,
    )
    console.print(
        f"[green]Plan approvals imported[/green] "
        f"run={summary.scan_run_id} updated={summary.updated} "
        f"skipped={summary.skipped} plan={summary.plan_id} "
        f"version={summary.plan_version}"
    )
    for error in summary.errors:
        console.print(f"[yellow]{error}[/yellow]")
    if summary.skipped:
        raise typer.Exit(code=2)


@nas_app.command("execute-plan")
def execute_plan_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
    raw_import_dir: str = RAW_IMPORT_OPTION,
    apply_changes: bool = typer.Option(
        False,
        "--apply",
        help="Actually copy approved files into 10_managed_library.",
    ),
    scan_run_id: int | None = typer.Option(None, "--scan-run-id"),
) -> None:
    """Dry-run approved proposals, or copy them with explicit --apply."""
    summary = execute_plan(
        config=build_config(workspace, raw_import_dir),
        apply=apply_changes,
        scan_run_id=scan_run_id,
    )
    console.print(
        f"[green]Plan execution complete[/green] "
        f"execution={summary.execution_id} mode={summary.mode} "
        f"processed={summary.processed} failed={summary.failed} "
        f"plan={summary.plan_id} version={summary.plan_version}"
    )
    console.print(summary.report_path)
    console.print(summary.backup_manifest_path)
    if summary.failed:
        raise typer.Exit(code=2)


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
    include_restricted: bool = typer.Option(
        False,
        "--include-restricted",
        help="Include restricted documents in local search results.",
    ),
) -> None:
    """Search the local SQLite inventory and extracted summaries."""
    results = search_documents(
        config=build_config(workspace),
        query=query,
        limit=limit,
        scan_run_id=scan_run_id,
        include_restricted=include_restricted,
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


@nas_app.command("verify-audit")
def verify_audit_cmd(
    workspace: str = typer.Option(..., "--workspace", "-w"),
) -> None:
    """Verify the tamper-evident SQLite audit chain."""
    config = build_config(workspace)
    with connect(config.db_path) as connection:
        audit_valid, invalid_audit_ids = verify_audit_chain(connection)
        review_valid, invalid_review_ids = verify_plan_review_chain(connection)
    if audit_valid and review_valid:
        console.print("[green]Audit and plan review chains verified[/green]")
        return
    if not audit_valid:
        console.print(
            "[bold red]Audit chain verification failed:[/bold red] "
            f"{invalid_audit_ids}"
        )
    if not review_valid:
        console.print(
            "[bold red]Plan review chain verification failed:[/bold red] "
            f"{invalid_review_ids}"
        )
    raise typer.Exit(code=1)


def validate_llm_consent(
    *,
    use_llm: bool,
    allow_external_llm: bool,
    allow_restricted_llm: bool,
) -> None:
    if use_llm and not allow_external_llm:
        raise typer.BadParameter(
            "--use-llm 会向外部模型发送脱敏元数据；"
            "请审阅数据政策后显式增加 --allow-external-llm。"
        )
    if allow_restricted_llm and not (use_llm and allow_external_llm):
        raise typer.BadParameter(
            "--allow-restricted-llm 必须与 --use-llm "
            "和 --allow-external-llm 一起使用。"
        )


def main() -> None:
    nas_app()


if __name__ == "__main__":
    main()
