import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from mcc.models.base import ChatMessage, ModelAdapter, ModelResponse
from mcc.nas.config import NasConfig
from mcc.nas.llm_planner import parse_llm_classification
from mcc.nas.pipeline import analyze_workspace


class JsonModel(ModelAdapter):
    def __init__(self, content: str) -> None:
        self.content = content
        self.messages: list[ChatMessage] = []
        self.tools: list[dict] = []

    def generate(
        self,
        messages: list[ChatMessage],
        tools: list[dict],
    ) -> ModelResponse:
        self.messages = messages
        self.tools = tools
        return ModelResponse(
            content=self.content,
            finish_reason="stop",
        )


class FailingModel(ModelAdapter):
    def generate(
        self,
        messages: list[ChatMessage],
        tools: list[dict],
    ) -> ModelResponse:
        raise RuntimeError("model unavailable")


class BatchEchoModel(ModelAdapter):
    def __init__(self) -> None:
        self.call_count = 0

    def generate(
        self,
        messages: list[ChatMessage],
        tools: list[dict],
    ) -> ModelResponse:
        self.call_count += 1
        content = messages[1].content
        items = json.loads(content.split("文档列表：", 1)[1].strip())
        return ModelResponse(
            content=json.dumps(
                [
                    {
                        "item_id": item["item_id"],
                        "owner": "批量归属",
                        "doc_type": "reports",
                        "year": "2024",
                        "document_date": "",
                        "topic": item["stem"],
                        "confidence": 0.82,
                        "needs_review": False,
                        "reason": "批量模型测试结果",
                    }
                    for item in items
                ],
                ensure_ascii=False,
            ),
            finish_reason="stop",
        )


def test_parse_llm_classification_accepts_json_fence() -> None:
    result = parse_llm_classification(
        """
        ```json
        {
          "owner": "销售部",
          "doc_type": "contracts",
          "year": "2024",
          "document_date": "2024-05-20",
          "topic": "重点客户合同",
          "confidence": 0.86,
          "needs_review": false,
          "reason": "文件名和摘要都包含合同信息"
        }
        ```
        """
    )

    assert result.owner == "销售部"
    assert result.doc_type == "contracts"
    assert result.year == "2024"
    assert result.document_date == "2024-05-20"
    assert result.topic == "重点客户合同"
    assert result.confidence == 0.86
    assert result.needs_review is False


def test_core_pipeline_refuses_external_llm_without_explicit_consent(
    tmp_path: Path,
) -> None:
    model = BatchEchoModel()
    config = NasConfig.from_workspace(tmp_path)

    with pytest.raises(PermissionError, match="allow_external_llm"):
        analyze_workspace(config, model=model)

    assert model.call_count == 0
    assert not config.db_path.exists()


def test_analyze_uses_llm_classification_without_modifying_raw_file(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    source = raw / "upload" / "random-name.txt"
    source.parent.mkdir()
    source.write_text("重点客户 合同 金额 100\n", encoding="utf-8")
    before = source.read_text(encoding="utf-8")
    model = JsonModel(
        """
        {
          "owner": "销售部",
          "doc_type": "contracts",
          "year": "2024",
          "document_date": "2024-05-20",
          "topic": "重点客户合同",
          "confidence": 0.91,
          "needs_review": false,
          "reason": "摘要包含重点客户合同"
        }
        """
    )

    summary = analyze_workspace(config, model=model, allow_external_llm=True)

    assert summary.plan.proposals == 1
    assert source.read_text(encoding="utf-8") == before
    assert "重点客户 合同" in model.messages[1].content
    assert model.tools == []

    with closing(sqlite3.connect(config.db_path)) as connection:
        row = connection.execute(
            """
            SELECT
                cs.suggested_owner,
                cs.suggested_doc_type,
                cs.suggested_year,
                cs.suggested_topic,
                mp.suggested_filename,
                mp.needs_review,
                mp.reason
            FROM classification_suggestions cs
            JOIN migration_proposals mp ON mp.file_id = cs.file_id
            """
        ).fetchone()
        consent = connection.execute(
            """
            SELECT actor, model_identity, prompt_version, allow_restricted,
                   eligible_file_count, redacted_metadata_only
            FROM llm_consent_events
            """
        ).fetchone()

    assert row[0] == "销售部"
    assert row[1] == "contracts"
    assert row[2] == "2024"
    assert row[3] == "重点客户合同"
    assert row[4].startswith("2024-05-20__")
    assert "销售部__contracts__重点客户合同" in row[4]
    assert row[5] == 0
    assert row[6].startswith("LLM:")
    assert consent is not None
    assert consent[0]
    assert consent[2].startswith("nas-llm-classification")
    assert consent[3:] == (0, 1, 1)


def test_llm_failure_falls_back_to_rules_and_marks_review(
    tmp_path: Path,
) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    source = raw / "sales" / "2024合同.txt"
    source.parent.mkdir()
    source.write_text("重点客户 合同 金额 100\n", encoding="utf-8")

    summary = analyze_workspace(
        config,
        model=FailingModel(),
        allow_external_llm=True,
    )

    assert summary.plan.proposals == 1
    assert summary.plan.needs_review == 1

    with closing(sqlite3.connect(config.db_path)) as connection:
        row = connection.execute(
            """
            SELECT
                cs.suggested_owner,
                cs.suggested_doc_type,
                mp.needs_review,
                mp.reason
            FROM classification_suggestions cs
            JOIN migration_proposals mp ON mp.file_id = cs.file_id
            """
        ).fetchone()

    assert row[0] == "sales"
    assert row[1] == "contracts"
    assert row[2] == 1
    assert "LLM 失败" in row[3]


def test_llm_batching_and_cache_reuse(tmp_path: Path) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    (raw / "a.txt").write_text("第一份报告\n", encoding="utf-8")
    (raw / "b.txt").write_text("第二份报告\n", encoding="utf-8")
    model = BatchEchoModel()

    first = analyze_workspace(
        config,
        model=model,
        llm_batch_size=10,
        allow_external_llm=True,
    )
    second = analyze_workspace(
        config,
        model=model,
        llm_batch_size=10,
        allow_external_llm=True,
    )

    assert first.plan.llm_requests == 1
    assert first.plan.llm_cache_hits == 0
    assert second.plan.llm_requests == 0
    assert second.plan.llm_cache_hits == 2
    assert model.call_count == 1

    with closing(sqlite3.connect(config.db_path)) as connection:
        cache_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM llm_classification_cache
            WHERE status = 'success'
            """
        ).fetchone()[0]

    assert cache_count == 2


def test_llm_max_files_limits_model_calls(tmp_path: Path) -> None:
    config = NasConfig.from_workspace(tmp_path)
    raw = config.raw_import_path
    raw.mkdir(parents=True)
    for index in range(3):
        (raw / f"{index}.txt").write_text(
            f"第 {index} 份报告\n",
            encoding="utf-8",
        )
    model = BatchEchoModel()

    summary = analyze_workspace(
        config,
        model=model,
        llm_batch_size=10,
        llm_max_files=1,
        use_llm_cache=False,
        allow_external_llm=True,
    )

    assert summary.plan.llm_requests == 1
    assert summary.plan.llm_skipped == 2
    assert summary.plan.needs_review >= 2
    assert model.call_count == 1
