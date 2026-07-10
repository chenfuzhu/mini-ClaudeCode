from dataclasses import dataclass
from pathlib import Path

from mcc.models.base import ModelAdapter
from mcc.nas.config import NasConfig
from mcc.nas.duplicates import DuplicateSummary, detect_duplicates
from mcc.nas.fingerprint import FingerprintSummary, fingerprint_scan
from mcc.nas.planner import PlanSummary, generate_migration_plan
from mcc.nas.reports import ReportSummary, generate_reports
from mcc.nas.scanner import ScanSummary, scan_workspace
from mcc.nas.text_extract import TextExtractSummary, extract_text_for_scan


@dataclass(frozen=True)
class AnalyzeSummary:
    scan: ScanSummary
    fingerprint: FingerprintSummary
    text_extract: TextExtractSummary
    duplicates: DuplicateSummary
    plan: PlanSummary
    reports: ReportSummary

    @property
    def report_paths(self) -> list[Path]:
        return self.reports.report_paths


def analyze_workspace(
    config: NasConfig,
    model: ModelAdapter | None = None,
    llm_batch_size: int = 8,
    llm_max_files: int | None = None,
    use_llm_cache: bool = True,
) -> AnalyzeSummary:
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
    )
    reports = generate_reports(config, scan.scan_run_id)

    return AnalyzeSummary(
        scan=scan,
        fingerprint=fingerprint,
        text_extract=text_extract,
        duplicates=duplicates,
        plan=plan,
        reports=reports,
    )
