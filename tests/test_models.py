import pytest

from mcc.models.base import (
    ChatMessage,
    ModelResponse,
)
from mcc.models.fake import FakeModelAdapter
from mcc.runtime.types import ToolCall


def test_fake_model_returns_text_response() -> None:
    model = FakeModelAdapter(
        responses=[
            ModelResponse(
                content="hello",
                finish_reason="stop",
            )
        ]
    )

    response = model.generate(
        messages=[
            ChatMessage(
                role="user",
                content="say hello",
            )
        ],
        tools=[],
    )

    assert response.content == "hello"
    assert response.finish_reason == "stop"
    assert response.tool_calls == []


def test_fake_model_returns_tool_call() -> None:
    model = FakeModelAdapter(
        responses=[
            ModelResponse(
                tool_calls=[
                    ToolCall(
                        call_id="call-001",
                        name="read_file",
                        arguments={"path": "README.md"},
                    )
                ],
                finish_reason="tool_calls",
            )
        ]
    )

    response = model.generate(
        messages=[
            ChatMessage(
                role="user",
                content="读取 README.md",
            )
        ],
        tools=[],
    )

    assert response.finish_reason == "tool_calls"
    assert len(response.tool_calls) == 1
    assert response.tool_calls[0].name == "read_file"
    assert response.tool_calls[0].arguments == {
        "path": "README.md"
    }


def test_fake_model_raises_when_responses_are_exhausted() -> None:
    model = FakeModelAdapter(
        responses=[]
    )

    with pytest.raises(
        RuntimeError,
        match="没有更多预设响应",
    ):
        model.generate(
            messages=[],
            tools=[],
        )