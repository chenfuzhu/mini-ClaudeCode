from dataclasses import dataclass

from mcc.nas.config import NasConfig
from mcc.nas.db import connect, latest_scan_run_id, log_audit


@dataclass(frozen=True)
class SearchResult:
    relative_path: str
    target_path: str
    summary: str
    score: int


def search_documents(
    config: NasConfig,
    query: str,
    limit: int = 10,
    scan_run_id: int | None = None,
) -> list[SearchResult]:
    terms = [
        term.lower()
        for term in query.split()
        if term.strip()
    ]
    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        rows = connection.execute(
            """
            SELECT
                f.relative_path,
                COALESCE(mp.target_path, '') AS target_path,
                COALESCE(te.summary, '') AS summary,
                COALESCE(te.keywords, '') AS keywords,
                f.name
            FROM files f
            LEFT JOIN text_extracts te ON te.file_id = f.id
            LEFT JOIN migration_proposals mp ON mp.file_id = f.id
            WHERE f.scan_run_id = ?
            """,
            (resolved_scan_run_id,),
        ).fetchall()
        results: list[SearchResult] = []
        for row in rows:
            haystack = " ".join(
                [
                    str(row["relative_path"]),
                    str(row["name"]),
                    str(row["summary"]),
                    str(row["keywords"]),
                    str(row["target_path"]),
                ]
            ).lower()
            score = sum(1 for term in terms if term in haystack)
            if score:
                results.append(
                    SearchResult(
                        relative_path=str(row["relative_path"]),
                        target_path=str(row["target_path"]),
                        summary=str(row["summary"]),
                        score=score,
                    )
                )

        results.sort(key=lambda item: (-item.score, item.relative_path))
        selected = results[:limit]
        log_audit(
            connection=connection,
            command="search",
            args={
                "workspace": str(config.workspace),
                "query": query,
                "limit": limit,
                "scan_run_id": resolved_scan_run_id,
            },
            status="success",
            processed_count=len(selected),
            failed_count=0,
            message="完成本地 SQLite 文档检索。",
        )
        return selected
