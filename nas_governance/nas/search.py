import re
from dataclasses import dataclass

from nas_governance.nas.config import NasConfig
from nas_governance.nas.db import connect, latest_scan_run_id, log_audit
from nas_governance.nas.locking import workspace_locked


@dataclass(frozen=True)
class SearchResult:
    relative_path: str
    target_path: str
    summary: str
    score: int


def rebuild_search_index(connection, scan_run_id: int) -> int:
    """Rebuild one immutable scan snapshot in the SQLite FTS5 index."""
    connection.execute(
        """
        DELETE FROM document_search
        WHERE rowid IN (
            SELECT id FROM files WHERE scan_run_id = ?
        )
        """,
        (scan_run_id,),
    )
    rows = connection.execute(
        """
        SELECT
            f.id,
            f.relative_path,
            f.name,
            COALESCE(te.summary, '') AS summary,
            COALESCE(te.keywords, '') AS keywords,
            COALESCE(mp.target_path, '') AS target_path
        FROM files f
        LEFT JOIN text_extracts te ON te.file_id = f.id
        LEFT JOIN migration_proposals mp ON mp.file_id = f.id
        WHERE f.scan_run_id = ?
        """,
        (scan_run_id,),
    ).fetchall()
    connection.executemany(
        """
        INSERT INTO document_search (
            rowid,
            relative_path,
            name,
            summary,
            keywords,
            target_path
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        [
            (
                int(row["id"]),
                augment_fts_text(str(row["relative_path"])),
                augment_fts_text(str(row["name"])),
                augment_fts_text(str(row["summary"])),
                augment_fts_text(str(row["keywords"])),
                augment_fts_text(str(row["target_path"])),
            )
            for row in rows
        ],
    )
    count = len(rows)
    connection.commit()
    return count


@workspace_locked("search")
def search_documents(
    config: NasConfig,
    query: str,
    limit: int = 10,
    scan_run_id: int | None = None,
    include_restricted: bool = False,
) -> list[SearchResult]:
    terms = query_terms(query)
    if not terms:
        return []

    with connect(config.db_path) as connection:
        resolved_scan_run_id = scan_run_id or latest_scan_run_id(connection)
        indexed = int(connection.execute(
            """
            SELECT COUNT(*)
            FROM document_search ds
            JOIN files f ON f.id = ds.rowid
            WHERE f.scan_run_id = ?
            """,
            (resolved_scan_run_id,),
        ).fetchone()[0])
        if not indexed:
            rebuild_search_index(connection, resolved_scan_run_id)

        fts_query = build_fts_query(query)
        rows = connection.execute(
            """
            SELECT
                f.relative_path,
                COALESCE(mp.target_path, '') AS target_path,
                COALESCE(te.summary, '') AS summary,
                COALESCE(te.keywords, '') AS keywords,
                f.name,
                bm25(document_search, 5.0, 3.0, 1.0, 2.0, 1.0) AS rank
            FROM document_search
            JOIN files f ON f.id = document_search.rowid
            LEFT JOIN text_extracts te ON te.file_id = f.id
            LEFT JOIN migration_proposals mp ON mp.file_id = f.id
            LEFT JOIN document_security ds ON ds.file_id = f.id
            WHERE document_search MATCH ?
              AND f.scan_run_id = ?
              AND (? OR COALESCE(ds.sensitivity_level, 'internal') != 'restricted')
            ORDER BY rank, f.relative_path
            LIMIT ?
            """,
            (
                fts_query,
                resolved_scan_run_id,
                1 if include_restricted else 0,
                limit,
            ),
        ).fetchall()

        results = [
            SearchResult(
                relative_path=str(row["relative_path"]),
                target_path=str(row["target_path"]),
                summary=str(row["summary"]),
                score=search_score(row, terms),
            )
            for row in rows
        ]
        log_audit(
            connection=connection,
            command="search",
            args={
                "workspace": str(config.workspace),
                "query": query,
                "limit": limit,
                "scan_run_id": resolved_scan_run_id,
                "include_restricted": include_restricted,
            },
            status="success",
            processed_count=len(results),
            failed_count=0,
            message="完成本地 SQLite FTS5 文档检索。",
        )
        return results


def query_terms(query: str) -> list[str]:
    return list(dict.fromkeys(
        term
        for group in query_term_groups(query)
        for term in group
    ))[:20]


def query_term_groups(query: str) -> list[list[str]]:
    groups: list[list[str]] = []
    for token in re.findall(
        r"[\u4e00-\u9fff]{1,}|[A-Za-z][A-Za-z0-9_-]+",
        query,
    ):
        lowered = token.lower()
        if re.fullmatch(r"[\u4e00-\u9fff]+", lowered):
            if len(lowered) == 1:
                groups.append([lowered])
            else:
                groups.append([
                    lowered[index : index + 2]
                    for index in range(len(lowered) - 1)
                ])
        else:
            groups.append([lowered])
    return groups[:20]


def build_fts_query(query: str) -> str:
    clauses = [
        "(" + " AND ".join(fts_quote(term) for term in group) + ")"
        for group in query_term_groups(query)
        if group
    ]
    return " OR ".join(clauses)


def augment_fts_text(value: str) -> str:
    """Add CJK unigram/bigram tokens so unicode61 supports substrings."""
    additions: list[str] = []
    for run in re.findall(r"[\u4e00-\u9fff]+", value):
        additions.extend(cjk_search_terms(run))
    if not additions:
        return value
    return f"{value} {' '.join(dict.fromkeys(additions))}"


def cjk_search_terms(value: str) -> list[str]:
    characters = list(value)
    bigrams = [value[index : index + 2] for index in range(len(value) - 1)]
    return [value, *characters, *bigrams]


def fts_quote(term: str) -> str:
    return '"' + term.replace('"', '""') + '"'


def search_score(row, terms: list[str]) -> int:
    haystack = " ".join(
        [
            str(row["relative_path"]),
            str(row["name"]),
            str(row["summary"]),
            str(row["keywords"]),
            str(row["target_path"]),
        ]
    ).lower()
    matched = sum(1 for term in terms if term in haystack)
    rank = abs(float(row["rank"] or 0.0))
    rank_bonus = max(0, 100 - min(int(rank * 1000), 100))
    return matched * 1000 + rank_bonus
