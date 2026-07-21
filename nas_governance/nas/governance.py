import csv
import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect, latest_scan_run_id, log_audit, utc_now
from nas_governance.nas.fingerprint import sha256_file
from nas_governance.nas.locking import workspace_lock, workspace_locked
from nas_governance.nas.quality import evaluate_quality_gate
from nas_governance.nas.search import rebuild_search_index
from nas_governance.nas.security import (
    ensure_private_file,
    restore_csv_cell,
    sanitize_csv_cell,
)
from nas_governance.nas.versioned_plans import (
    latest_plan,
    review_actor,
    review_plan_item,
    validate_review_target,
    verify_plan_review_chain,
)

VALID_STATUSES = {"pending", "approved", "rejected", "needs_review"}
MAX_TARGET_PATH_LENGTH = 240


@dataclass(frozen=True)
class ApprovalSummary:
    scan_run_id: int
    updated: int
    skipped: int
    plan_id: str = ""
    plan_version: int = 0
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class ExecutionSummary:
    execution_id: int
    mode: str
    processed: int
    failed: int
    report_path: Path
    backup_manifest_path: Path
    plan_id: str = ""
    plan_version: int = 0


@dataclass(frozen=True)
class RollbackSummary:
    execution_id: int
    rollback_plan_path: Path
    items: int


@dataclass
class _PreparedProposal:
    proposal_id: int
    plan_id: str
    plan_version: int
    plan_item_id: int
    source: Path
    target: Path
    expected_sha256: str | None
    current_sha256: str | None = None
    error: str = ""
    execution_item_id: int | None = None


@workspace_locked("approve-plan")
def approve_plan_from_csv(
    config: NasConfig,
    plan_csv: str | Path,
    scan_run_id: int | None = None,
    reviewer: str | None = None,
) -> ApprovalSummary:
    path = config.resolve_inside_workspace(plan_csv)
    reviewer_identity = (reviewer or review_actor()).strip()
    if not reviewer_identity:
        raise ValueError("审核人不能为空")
    if len(reviewer_identity) > 200:
        raise ValueError("审核人名称过长")
    config.ensure_workspace_dirs()
    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        plan = latest_plan(connection, resolved_scan_run_id)
        if plan is None:
            raise RuntimeError(
                f"扫描 {resolved_scan_run_id} 尚无版本化计划。"
            )
        resolved_plan_id = str(plan["plan_id"])
        resolved_plan_version = int(plan["plan_version"])
        updated = 0
        skipped = 0
        errors: list[str] = []

        with path.open("r", encoding="utf-8", newline="") as file:
            reader = csv.DictReader(file)
            required_fields = {
                "plan_id",
                "plan_version",
                "plan_item_id",
                "row_version",
                "relative_path",
                "source_path",
                "source_sha256",
                "target_path",
                "status",
            }
            missing = required_fields.difference(reader.fieldnames or ())
            if missing:
                raise ValueError(
                    "审核 CSV 缺少版本控制字段: "
                    + ", ".join(sorted(missing))
                )
            for line_number, row in enumerate(reader, start=2):
                try:
                    csv_plan_id = (row.get("plan_id") or "").strip()
                    csv_plan_version = int(row.get("plan_version") or "")
                    plan_item_id = int(row.get("plan_item_id") or "")
                    row_version = int(row.get("row_version") or "")
                    relative_path = restore_csv_cell(
                        (row.get("relative_path") or "").strip()
                    )
                    source_path = restore_csv_cell(
                        (row.get("source_path") or "").strip()
                    )
                    source_sha256 = (row.get("source_sha256") or "").strip().lower()
                    status = (row.get("status") or "").strip()
                    target_path = restore_csv_cell(
                        (row.get("target_path") or "").strip()
                    )
                    comment = restore_csv_cell(
                        (row.get("review_comment") or "").strip()
                    )
                    if len(comment) > 2_000:
                        raise ValueError("审核意见超过 2000 字符")
                    if csv_plan_id != resolved_plan_id:
                        raise ValueError("CSV plan_id 不是当前扫描的最新计划")
                    if csv_plan_version != resolved_plan_version:
                        raise ValueError("CSV plan_version 不是当前扫描的最新版本")
                    if not relative_path or status not in VALID_STATUSES:
                        raise ValueError("相对路径或审核状态无效")

                    item = connection.execute(
                        """
                        SELECT relative_path, source_path, source_sha256
                        FROM governance_plan_items
                        WHERE id = ? AND plan_id = ?
                        """,
                        (plan_item_id, resolved_plan_id),
                    ).fetchone()
                    if item is None:
                        raise ValueError("计划项不存在")
                    if relative_path != str(item["relative_path"]):
                        raise ValueError("不可修改 relative_path")
                    if source_path != str(item["source_path"]):
                        raise ValueError("不可修改 source_path")
                    if source_sha256 != str(item["source_sha256"]).lower():
                        raise ValueError("不可修改 source_sha256")
                    validated_target = validate_review_target(
                        target_path,
                        config.managed_library_dir,
                    )
                    review_plan_item(
                        connection,
                        plan_id=resolved_plan_id,
                        plan_item_id=plan_item_id,
                        expected_row_version=row_version,
                        new_status=status,
                        new_target_path=validated_target,
                        reviewer=reviewer_identity,
                        comment=comment,
                    )
                    updated += 1
                except (OSError, TypeError, ValueError, RuntimeError) as exc:
                    skipped += 1
                    errors.append(f"line {line_number}: {exc}")

        if updated:
            rebuild_search_index(connection, resolved_scan_run_id)
        else:
            connection.commit()
        log_audit(
            connection=connection,
            command="approve-plan",
            args={
                "workspace": str(config.workspace),
                "plan_csv": str(path),
                "scan_run_id": resolved_scan_run_id,
                "plan_id": resolved_plan_id,
                "plan_version": resolved_plan_version,
                "reviewer": reviewer_identity,
            },
            status="success" if skipped == 0 else "partial",
            processed_count=updated,
            failed_count=skipped,
            message="完成人工审核计划导入。",
        )

    return ApprovalSummary(
        scan_run_id=resolved_scan_run_id,
        updated=updated,
        skipped=skipped,
        plan_id=resolved_plan_id,
        plan_version=resolved_plan_version,
        errors=tuple(errors),
    )


def execute_plan(
    config: NasConfig,
    apply: bool = False,
    scan_run_id: int | None = None,
) -> ExecutionSummary:
    with workspace_lock(config.workspace, operation="execute-plan"):
        try:
            return _execute_plan_locked(
                config=config,
                apply=apply,
                scan_run_id=scan_run_id,
            )
        except BaseException as exc:
            record_blocked_execution(config, apply, scan_run_id, exc)
            raise


def _execute_plan_locked(
    config: NasConfig,
    apply: bool = False,
    scan_run_id: int | None = None,
) -> ExecutionSummary:
    config.ensure_workspace_dirs()
    mode = "apply" if apply else "dry-run"

    with connect(config.db_path) as connection:
        reconcile_stale_executions(connection, config.workspace)
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        plan = latest_plan(connection, resolved_scan_run_id)
        if plan is None:
            raise RuntimeError(
                f"扫描 {resolved_scan_run_id} 尚无版本化执行计划。"
            )
        resolved_plan_id = str(plan["plan_id"])
        resolved_plan_version = int(plan["plan_version"])
        if apply:
            current_quality_gate = evaluate_quality_gate(
                connection,
                config,
                resolved_scan_run_id,
            )
            if not current_quality_gate.passed:
                raise PermissionError(
                    "当前扫描未通过治理质量门禁，禁止 --apply。"
                )
        if apply and not bool(int(plan["quality_gate_passed"])):
            raise PermissionError(
                "当前计划生成时未通过治理质量门禁；请修复问题并重新生成计划。"
            )
        review_chain_valid, invalid_review_ids = verify_plan_review_chain(
            connection,
            resolved_plan_id,
        )
        if not review_chain_valid:
            raise PermissionError(
                "计划审核事件链校验失败，禁止执行："
                f"{invalid_review_ids}"
            )
        unverified_approvals = connection.execute(
            """
            SELECT COUNT(*)
            FROM governance_plan_items gpi
            WHERE gpi.plan_id = ?
              AND gpi.status = 'approved'
              AND NOT EXISTS (
                  SELECT 1
                  FROM plan_review_events pre
                  WHERE pre.plan_item_id = gpi.id
                    AND pre.plan_id = gpi.plan_id
                    AND pre.id = (
                        SELECT MAX(latest.id)
                        FROM plan_review_events latest
                        WHERE latest.plan_item_id = gpi.id
                          AND latest.plan_id = gpi.plan_id
                    )
                    AND pre.new_status = gpi.status
                    AND pre.new_target_path = gpi.target_path
                    AND pre.row_version = gpi.row_version
                    AND pre.reviewer = COALESCE(gpi.reviewer, '')
                    AND pre.comment = COALESCE(gpi.review_comment, '')
                    AND pre.reviewed_at = COALESCE(gpi.reviewed_at, '')
              )
            """,
            (resolved_plan_id,),
        ).fetchone()
        if unverified_approvals and int(unverified_approvals[0]):
            raise PermissionError("存在无有效审核事件的已批准计划项，禁止执行。")
        proposals = fetch_approved_proposals(connection, resolved_scan_run_id)
        execution_id = create_execution(
            connection,
            config=config,
            mode=mode,
            backup_manifest_path=None,
            plan_id=resolved_plan_id,
            plan_version=resolved_plan_version,
        )
        report_path = (
            config.reviewed_plan_dir
            / f"execution_{mode}_{execution_id}.csv"
        )
        backup_manifest_path = (
            config.reviewed_plan_dir
            / f"backup_manifest_{mode}_{execution_id}.json"
        )
        prepared_proposals = preflight_execution_plan(config, proposals)
        if apply and any(proposal.error for proposal in prepared_proposals):
            for proposal in prepared_proposals:
                if not proposal.error:
                    append_preflight_error(
                        proposal,
                        "整批计划预检失败；为避免部分执行，本项未复制",
                    )
        for proposal in prepared_proposals:
            initial_status = (
                "error"
                if proposal.error
                else "pending"
                if apply
                else "validated"
            )
            cursor = connection.execute(
                """
                INSERT INTO plan_execution_items (
                    execution_id,
                    proposal_id,
                    plan_item_id,
                    action,
                    source_path,
                    target_path,
                    source_sha256,
                    status,
                    error,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    execution_id,
                    proposal.proposal_id,
                    proposal.plan_item_id,
                    "copy_to_managed_library",
                    str(proposal.source),
                    str(proposal.target),
                    proposal.current_sha256,
                    initial_status,
                    proposal.error or None,
                    utc_now(),
                ),
            )
            if cursor.lastrowid is None:
                raise RuntimeError("创建执行日志项失败")
            proposal.execution_item_id = int(cursor.lastrowid)
        # Persist the execution journal before any external file is published.
        connection.commit()
        processed = 0
        failed = 0
        manifest_items = []
        report_rows = []

        for proposal in prepared_proposals:
            source = proposal.source
            target = proposal.target
            action = "copy_to_managed_library"
            source_hash = proposal.current_sha256
            target_hash = None
            status = "validated" if not apply else "ok"
            error = proposal.error

            if error:
                status = "error"
                failed += 1
            elif apply:
                try:
                    target_hash = atomic_copy_verified(
                        source=source,
                        target=target,
                        expected_sha256=proposal.expected_sha256,
                        raw_import_path=config.raw_import_path,
                        managed_library_dir=config.managed_library_dir,
                    )
                except Exception as exc:
                    status = "error"
                    error = str(exc)
                    failed += 1

            processed += 1
            if proposal.execution_item_id is None:
                raise RuntimeError("执行日志项未初始化")
            connection.execute(
                """
                UPDATE plan_execution_items
                SET source_sha256 = ?,
                    status = ?,
                    error = ?
                WHERE id = ?
                """,
                (
                    source_hash,
                    status,
                    error or None,
                    proposal.execution_item_id,
                ),
            )
            # The database journal is the recovery source of truth; reports are
            # derived artifacts and may fail independently.
            connection.commit()
            report_rows.append({
                "proposal_id": proposal.proposal_id,
                "plan_id": proposal.plan_id,
                "plan_version": proposal.plan_version,
                "plan_item_id": proposal.plan_item_id,
                "action": action,
                "source_path": str(source),
                "target_path": str(target),
                "mode": mode,
                "status": status,
                "error": error,
            })
            manifest_items.append({
                "proposal_id": proposal.proposal_id,
                "plan_id": proposal.plan_id,
                "plan_version": proposal.plan_version,
                "plan_item_id": proposal.plan_item_id,
                "source_path": str(source),
                "target_path": str(target),
                "source_sha256": source_hash,
                "scanned_sha256": proposal.expected_sha256,
                "target_sha256": target_hash,
                "mode": mode,
                "status": status,
                "rollback_eligible": apply and status == "ok",
            })

        write_execution_report(report_path, report_rows)
        write_backup_manifest(
            backup_manifest_path,
            execution_id=execution_id,
            mode=mode,
            plan_id=resolved_plan_id,
            plan_version=resolved_plan_version,
            items=manifest_items,
        )
        complete_execution(
            connection,
            execution_id=execution_id,
            status="success" if failed == 0 else "partial",
            processed_count=processed,
            failed_count=failed,
            backup_manifest_path=backup_manifest_path,
        )
        log_audit(
            connection=connection,
            command="execute-plan",
            args={
                "workspace": str(config.workspace),
                "mode": mode,
                "scan_run_id": resolved_scan_run_id,
                "plan_id": resolved_plan_id,
                "plan_version": resolved_plan_version,
            },
            status="success" if failed == 0 else "partial",
            processed_count=processed,
            failed_count=failed,
            report_paths=[str(report_path), str(backup_manifest_path)],
            message="完成治理计划执行模拟或受控复制。",
        )

    return ExecutionSummary(
        execution_id=execution_id,
        mode=mode,
        processed=processed,
        failed=failed,
        report_path=report_path,
        backup_manifest_path=backup_manifest_path,
        plan_id=resolved_plan_id,
        plan_version=resolved_plan_version,
    )


@workspace_locked("rollback-plan")
def generate_rollback_plan(
    config: NasConfig,
    execution_id: int,
) -> RollbackSummary:
    config.ensure_workspace_dirs()
    path = config.reviewed_plan_dir / f"rollback_plan_execution_{execution_id}.csv"
    with connect(config.db_path) as connection:
        execution = connection.execute(
            "SELECT mode FROM plan_executions WHERE id = ?",
            (execution_id,),
        ).fetchone()
        if execution is None:
            raise ValueError(f"执行记录不存在: {execution_id}")
        if str(execution["mode"]) != "apply":
            raise ValueError(
                f"dry-run 执行不包含已复制文件，不能生成回滚计划: {execution_id}"
            )

        rows = connection.execute(
            """
            SELECT target_path, source_path, source_sha256, status
            FROM plan_execution_items
            WHERE execution_id = ?
              AND status = 'ok'
            ORDER BY id
            """,
            (execution_id,),
        ).fetchall()
        with path.open("w", encoding="utf-8", newline="") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "rollback_action",
                    "target_path_to_remove",
                    "original_source_path",
                    "source_sha256",
                    "note",
                ],
            )
            writer.writeheader()
            for row in rows:
                writer.writerow({
                    "rollback_action": "remove_copied_target",
                    "target_path_to_remove": sanitize_csv_cell(row["target_path"]),
                    "original_source_path": sanitize_csv_cell(row["source_path"]),
                    "source_sha256": row["source_sha256"],
                    "note": "本项目执行采用 copy2，不删除原始文件；回滚只需人工确认后移除正式库副本。",
                })
        ensure_private_file(path)

        log_audit(
            connection=connection,
            command="rollback-plan",
            args={
                "workspace": str(config.workspace),
                "execution_id": execution_id,
            },
            status="success",
            processed_count=len(rows),
            failed_count=0,
            report_paths=[str(path)],
            message="完成回滚计划生成。",
        )

    return RollbackSummary(
        execution_id=execution_id,
        rollback_plan_path=path,
        items=len(rows),
    )


def fetch_approved_proposals(connection, scan_run_id: int):
    return connection.execute(
        """
        SELECT
            mp.id AS proposal_id,
            gp.plan_id,
            gp.plan_version,
            gpi.id AS plan_item_id,
            gpi.source_path,
            gpi.target_path,
            gpi.source_sha256 AS scanned_sha256,
            CASE
                WHEN length(gpi.source_sha256) = 64 THEN 'success'
                ELSE 'missing'
            END AS hash_status
        FROM governance_plans gp
        JOIN governance_plan_items gpi ON gpi.plan_id = gp.plan_id
        JOIN migration_proposals mp ON mp.file_id = gpi.file_id
        WHERE gp.plan_id = (
            SELECT plan_id
            FROM governance_plans
            WHERE scan_run_id = ?
            ORDER BY plan_version DESC, id DESC
            LIMIT 1
        )
          AND gpi.status = 'approved'
          AND EXISTS (
              SELECT 1
              FROM plan_review_events pre
              WHERE pre.plan_item_id = gpi.id
                AND pre.plan_id = gpi.plan_id
                AND pre.id = (
                    SELECT MAX(latest.id)
                    FROM plan_review_events latest
                    WHERE latest.plan_item_id = gpi.id
                      AND latest.plan_id = gpi.plan_id
                )
                AND pre.new_status = gpi.status
                AND pre.new_target_path = gpi.target_path
                AND pre.row_version = gpi.row_version
                AND pre.reviewer = COALESCE(gpi.reviewer, '')
                AND pre.comment = COALESCE(gpi.review_comment, '')
                AND pre.reviewed_at = COALESCE(gpi.reviewed_at, '')
          )
        ORDER BY gpi.relative_path
        """,
        (scan_run_id,),
    ).fetchall()


def preflight_execution_plan(
    config: NasConfig,
    proposals,
) -> list[_PreparedProposal]:
    """Validate the complete plan before any item can be copied."""
    prepared: list[_PreparedProposal] = []
    proposals_by_target: dict[str, list[_PreparedProposal]] = {}

    for proposal in proposals:
        source = Path(str(proposal["source_path"]))
        target = Path(str(proposal["target_path"]))
        expected_sha256 = normalize_sha256(proposal["scanned_sha256"])
        item = _PreparedProposal(
            proposal_id=int(proposal["proposal_id"]),
            plan_id=str(proposal["plan_id"]),
            plan_version=int(proposal["plan_version"]),
            plan_item_id=int(proposal["plan_item_id"]),
            source=source,
            target=target,
            expected_sha256=expected_sha256,
        )

        source_is_valid = False
        try:
            item.source = validate_source_path(
                source,
                config.raw_import_path,
            )
            source_is_valid = True
        except Exception as exc:
            append_preflight_error(item, str(exc))

        try:
            item.target = validate_target_path(
                target,
                config.managed_library_dir,
            )
            proposals_by_target.setdefault(str(item.target), []).append(item)
        except Exception as exc:
            append_preflight_error(item, str(exc))

        if str(proposal["hash_status"] or "") != "success" or expected_sha256 is None:
            append_preflight_error(
                item,
                "缺少扫描阶段成功生成的 SHA-256，禁止执行复制",
            )
        elif source_is_valid:
            try:
                item.current_sha256 = sha256_file(item.source)
                if item.current_sha256.lower() != expected_sha256:
                    append_preflight_error(
                        item,
                        "源文件 SHA-256 与扫描记录不一致，文件可能已被修改",
                    )
            except Exception as exc:
                append_preflight_error(item, f"源文件哈希校验失败: {exc}")

        prepared.append(item)

    for same_target_items in proposals_by_target.values():
        if len(same_target_items) < 2:
            continue
        proposal_ids = ", ".join(
            str(item.proposal_id)
            for item in same_target_items
        )
        for item in same_target_items:
            append_preflight_error(
                item,
                f"计划内目标路径重复，涉及 proposal_id: {proposal_ids}",
            )

    return prepared


def validate_execution_item(
    source: Path,
    target: Path,
    *,
    raw_import_path: Path | None = None,
    managed_library_dir: Path | None = None,
) -> None:
    """Validate one execution item while preserving the legacy call shape."""
    if raw_import_path is None:
        if not source.exists():
            raise FileNotFoundError(f"源文件不存在: {source}")
        if not source.is_file():
            raise ValueError(f"源路径不是文件: {source}")
    else:
        validate_source_path(source, raw_import_path)

    if managed_library_dir is None:
        if path_lexists(target):
            raise FileExistsError(f"目标路径已存在: {target}")
        if len(str(target)) > MAX_TARGET_PATH_LENGTH:
            raise ValueError(f"目标路径过长: {target}")
    else:
        validate_target_path(target, managed_library_dir)


def validate_source_path(source: Path, raw_import_path: Path) -> Path:
    resolve_within(
        source,
        raw_import_path,
        label="源文件",
        strict=False,
    )
    if not source.exists():
        raise FileNotFoundError(f"源文件不存在: {source}")
    resolved = resolve_within(
        source,
        raw_import_path,
        label="源文件",
        strict=True,
    )
    if not resolved.is_file():
        raise ValueError(f"源路径不是文件: {source}")
    return resolved


def validate_target_path(target: Path, managed_library_dir: Path) -> Path:
    if managed_library_dir.is_symlink():
        raise PermissionError(
            f"正式库根目录不能是符号链接: {managed_library_dir}"
        )
    resolved = resolve_within(
        target,
        managed_library_dir,
        label="目标文件",
        strict=False,
    )
    if path_lexists(target):
        raise FileExistsError(f"目标路径已存在: {target}")
    if len(str(resolved)) > MAX_TARGET_PATH_LENGTH:
        raise ValueError(f"目标路径过长: {resolved}")
    if resolved == managed_library_dir.resolve(strict=True):
        raise ValueError(f"目标路径不能是正式库目录本身: {target}")
    return resolved


def resolve_within(
    path: Path,
    root: Path,
    *,
    label: str,
    strict: bool,
) -> Path:
    root_resolved = root.expanduser().resolve(strict=True)
    resolved = path.expanduser().resolve(strict=strict)
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise PermissionError(
            f"{label}越过允许边界: {path}（允许范围: {root_resolved}）"
        ) from exc
    return resolved


def atomic_copy_verified(
    *,
    source: Path,
    target: Path,
    expected_sha256: str | None,
    raw_import_path: Path,
    managed_library_dir: Path,
) -> str:
    expected = normalize_sha256(expected_sha256)
    if expected is None:
        raise ValueError("缺少有效的扫描 SHA-256，禁止执行复制")

    source = validate_source_path(source, raw_import_path)
    target = validate_target_path(target, managed_library_dir)
    current_sha256 = sha256_file(source)
    if current_sha256.lower() != expected:
        raise ValueError("源文件 SHA-256 与扫描记录不一致，文件可能已被修改")

    target.parent.mkdir(parents=True, exist_ok=True)
    runtime_target = validate_target_path(target, managed_library_dir)
    if runtime_target != target:
        raise PermissionError("目标路径在执行期间发生变化，已中止复制")

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=target.parent,
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    published = False

    try:
        shutil.copy2(source, temporary_path)
        fsync_file(temporary_path)
        temporary_hash = sha256_file(temporary_path)
        if temporary_hash.lower() != expected:
            raise ValueError("临时副本 SHA-256 校验失败")

        runtime_target = validate_target_path(target, managed_library_dir)
        if runtime_target != target:
            raise PermissionError("目标路径在发布前发生变化，已中止复制")
        # A hard-link publish is atomic and refuses to overwrite a concurrently
        # created target. Unsupported filesystems fail closed instead of risking
        # replacement of an unrelated NAS file.
        os.link(temporary_path, target)
        published = True
        temporary_path.unlink()
        fsync_directory(target.parent)

        target_hash = sha256_file(target)
        if target_hash.lower() != expected:
            raise ValueError("正式库副本 SHA-256 校验失败")
        return target_hash
    except Exception:
        if path_lexists(temporary_path):
            temporary_path.unlink()
        if published and path_lexists(target):
            target.unlink()
            try:
                fsync_directory(target.parent)
            except OSError:
                pass
        raise


def fsync_file(path: Path) -> None:
    with path.open("rb") as file:
        os.fsync(file.fileno())


def fsync_directory(path: Path) -> None:
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def normalize_sha256(value: object) -> str | None:
    if value is None:
        return None
    candidate = str(value).strip().lower()
    if len(candidate) != 64:
        return None
    if any(character not in "0123456789abcdef" for character in candidate):
        return None
    return candidate


def path_lexists(path: Path) -> bool:
    return os.path.lexists(path)


def append_preflight_error(item: _PreparedProposal, message: str) -> None:
    item.error = f"{item.error}; {message}" if item.error else message


def create_execution(
    connection,
    config: NasConfig,
    mode: str,
    backup_manifest_path: Path | None,
    plan_id: str,
    plan_version: int,
) -> int:
    cursor = connection.execute(
        """
        INSERT INTO plan_executions (
            started_at,
            workspace,
            mode,
            status,
            backup_manifest_path,
            plan_id,
            plan_version
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            utc_now(),
            str(config.workspace),
            mode,
            "running",
            (
                str(backup_manifest_path)
                if backup_manifest_path is not None
                else None
            ),
            plan_id,
            plan_version,
        ),
    )
    connection.commit()
    if cursor.lastrowid is None:
        raise RuntimeError("创建计划执行记录失败")
    return int(cursor.lastrowid)


def reconcile_stale_executions(connection, workspace: Path) -> int:
    cursor = connection.execute(
        """
        UPDATE plan_executions
        SET status = 'failed',
            completed_at = COALESCE(completed_at, ?)
        WHERE workspace = ?
          AND status = 'running'
        """,
        (utc_now(), str(workspace)),
    )
    connection.commit()
    return int(cursor.rowcount)


def record_blocked_execution(
    config: NasConfig,
    apply: bool,
    scan_run_id: int | None,
    error: BaseException,
) -> None:
    """Best-effort failure reconciliation without masking the original error."""
    try:
        with connect(config.db_path) as connection:
            reconciled = reconcile_stale_executions(connection, config.workspace)
            try:
                resolved_scan_run_id = scan_run_id or latest_scan_run_id(
                    connection,
                    require_completed=False,
                )
            except RuntimeError:
                resolved_scan_run_id = None
            log_audit(
                connection=connection,
                command="execute-plan",
                args={
                    "workspace": str(config.workspace),
                    "mode": "apply" if apply else "dry-run",
                    "scan_run_id": resolved_scan_run_id,
                },
                status="blocked",
                processed_count=0,
                failed_count=max(reconciled, 1),
                message=f"治理计划执行被阻止: {type(error).__name__}: {error}",
            )
    except BaseException:
        return


def complete_execution(
    connection,
    execution_id: int,
    status: str,
    processed_count: int,
    failed_count: int,
    backup_manifest_path: Path,
) -> None:
    connection.execute(
        """
        UPDATE plan_executions
        SET completed_at = ?,
            status = ?,
            processed_count = ?,
            failed_count = ?,
            backup_manifest_path = ?
        WHERE id = ?
        """,
        (
            utc_now(),
            status,
            processed_count,
            failed_count,
            str(backup_manifest_path),
            execution_id,
        ),
    )
    connection.commit()


def write_execution_report(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "proposal_id",
                "plan_id",
                "plan_version",
                "plan_item_id",
                "action",
                "source_path",
                "target_path",
                "mode",
                "status",
                "error",
            ],
        )
        writer.writeheader()
        writer.writerows(
            {
                field: sanitize_csv_cell(row.get(field))
                for field in writer.fieldnames
            }
            for row in rows
        )
    ensure_private_file(path)


def write_backup_manifest(
    path: Path,
    execution_id: int,
    mode: str,
    plan_id: str,
    plan_version: int,
    items: list[dict[str, object]],
) -> None:
    payload = {
        "execution_id": execution_id,
        "mode": mode,
        "plan_id": plan_id,
        "plan_version": plan_version,
        "created_at": utc_now(),
        "note": "apply 模式使用 copy2 写入正式库，不删除原始导入区文件。",
        "items": items,
    }
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    ensure_private_file(path)
