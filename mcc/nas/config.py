from dataclasses import dataclass
from pathlib import Path


WORKSPACE_DIRS = (
    "00_raw_import",
    "01_inventory",
    "02_analysis",
    "03_proposals",
    "04_reviewed_plan",
    "10_managed_library",
)

PARSEABLE_EXTENSIONS = {
    ".txt",
    ".md",
    ".csv",
    ".pdf",
    ".docx",
    ".xlsx",
    ".pptx",
}

LEGACY_OFFICE_EXTENSIONS = {
    ".doc",
    ".xls",
    ".ppt",
}


@dataclass(frozen=True)
class NasConfig:
    workspace: Path
    raw_import_dir: str = "00_raw_import"
    inventory_db: Path | None = None
    reports_dir: Path | None = None

    @classmethod
    def from_workspace(
        cls,
        workspace: str | Path,
        raw_import_dir: str = "00_raw_import",
        inventory_db: str | Path | None = None,
        reports_dir: str | Path | None = None,
    ) -> "NasConfig":
        workspace_path = Path(workspace).expanduser().resolve()
        db_path = (
            Path(inventory_db).expanduser().resolve()
            if inventory_db is not None
            else workspace_path / "01_inventory" / "inventory.sqlite"
        )
        report_path = (
            Path(reports_dir).expanduser().resolve()
            if reports_dir is not None
            else workspace_path / "03_proposals"
        )

        return cls(
            workspace=workspace_path,
            raw_import_dir=raw_import_dir,
            inventory_db=db_path,
            reports_dir=report_path,
        )

    @property
    def raw_import_path(self) -> Path:
        return self.workspace / self.raw_import_dir

    @property
    def inventory_dir(self) -> Path:
        return self.workspace / "01_inventory"

    @property
    def analysis_dir(self) -> Path:
        return self.workspace / "02_analysis"

    @property
    def proposals_dir(self) -> Path:
        return self.workspace / "03_proposals"

    @property
    def reviewed_plan_dir(self) -> Path:
        return self.workspace / "04_reviewed_plan"

    @property
    def managed_library_dir(self) -> Path:
        return self.workspace / "10_managed_library"

    @property
    def db_path(self) -> Path:
        assert self.inventory_db is not None
        return self.inventory_db

    @property
    def output_reports_dir(self) -> Path:
        assert self.reports_dir is not None
        return self.reports_dir

    def ensure_workspace_dirs(self) -> None:
        self.workspace.mkdir(parents=True, exist_ok=True)
        for dirname in WORKSPACE_DIRS:
            (self.workspace / dirname).mkdir(parents=True, exist_ok=True)

    def ensure_output_dirs(self) -> None:
        self.inventory_dir.mkdir(parents=True, exist_ok=True)
        self.analysis_dir.mkdir(parents=True, exist_ok=True)
        self.output_reports_dir.mkdir(parents=True, exist_ok=True)

    def resolve_inside_workspace(self, path: str | Path) -> Path:
        candidate = Path(path).expanduser()
        if candidate.is_absolute():
            resolved = candidate.resolve()
        else:
            resolved = (self.workspace / candidate).resolve()

        try:
            resolved.relative_to(self.workspace)
        except ValueError as exc:
            raise PermissionError(
                f"不允许访问 NAS 工作区之外的路径: {path}"
            ) from exc

        return resolved


def is_parseable_extension(suffix: str) -> bool:
    return suffix.lower() in PARSEABLE_EXTENSIONS


def is_legacy_office_extension(suffix: str) -> bool:
    return suffix.lower() in LEGACY_OFFICE_EXTENSIONS

