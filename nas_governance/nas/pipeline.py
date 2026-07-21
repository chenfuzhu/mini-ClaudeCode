from dataclasses import dataclass
from pathlib import Path

from nas_governance.models.base import ModelAdapter
from nas_governance.nas.config import NasConfig
from nas_governance.nas.duplicates import DuplicateSummary, detect_duplicates
from nas_governance.nas.fingerprint import FingerprintSummary, fingerprint_scan
from nas_governance.nas.locking import workspace_lock
from nas_governance.nas.planner import (
    PlanSummary,
    generate_migration_plan,
    validate_external_llm_authorization,
)
from nas_governance.nas.quality import QualityGateResult
from nas_governance.nas.reports import ReportSummary, generate_reports
from nas_governance.nas.scanner import ScanSummary, scan_workspace
from nas_governance.nas.text_extract import TextExtractSummary, extract_text_for_scan


@dataclass(frozen=True)
class AnalyzeSummary:
    scan: ScanSummary
    fingerprint: FingerprintSummary
    text_extract: TextExtractSummary
    duplicates: DuplicateSummary
    plan: PlanSummary
    reports: ReportSummary
    quality_gate: QualityGateResult

    @property
    def report_paths(self) -> list[Path]:
        return self.reports.report_paths


def analyze_workspace(
    config: NasConfig,
    model: ModelAdapter | None = None,
    llm_batch_size: int = 8,
    llm_max_files: int | None = None,
    use_llm_cache: bool = True,
    allow_external_llm: bool = False,
    allow_restricted_llm: bool = False,
) -> AnalyzeSummary:
    validate_external_llm_authorization(
        model=model,
        allow_external_llm=allow_external_llm,
        allow_restricted_llm=allow_restricted_llm,
    )
    with workspace_lock(config.workspace, operation="analyze"):
        scan = scan_workspace(config)
        fingerprint = fingerprint_scan(config, scan.scan_run_id)
        text_extract = extract_text_for_scan(config, scan.scan_run_id)
        duplicates = detect_duplicates(config, scan.scan_run_id)
        plan = generate_migration_plan(
            config,
            scan.scan_run_id,
            model=model,
            llm_batch_size=llm_batch_size,
            llm_max_files=llm_max_files,
            use_llm_cache=use_llm_cache,
            allow_external_llm=allow_external_llm,
            allow_restricted_llm=allow_restricted_llm,
        )
        quality_gate = plan.quality_gate
        reports = generate_reports(
            config,
            scan.scan_run_id,
            quality_gate=quality_gate,
        )

    return AnalyzeSummary(
        scan=scan,
        fingerprint=fingerprint,
        text_extract=text_extract,
        duplicates=duplicates,
        plan=plan,
        reports=reports,
        quality_gate=quality_gate,
    )
