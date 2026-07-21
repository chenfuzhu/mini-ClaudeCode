from typing import Any

import pytest

from nas_governance.models.base import ChatMessage
from nas_governance.models.openai_compatible import (
    OpenAICompatibleAdapter,
    OpenAICompatibleConfig,
)


class RecordingTransport:
    def __init__(self, response: dict[str, Any]) -> None:
        self.response = response
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout: float,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "url": url,
                "headers": headers,
                "payload": payload,
                "timeout": timeout,
            }
        )
        return self.response


def test_chat_adapter_is_text_only() -> None:
    transport = RecordingTransport(
        response={
            "choices": [
                {
                    "message": {"content": "classification-json"},
                    "finish_reason": "stop",
                }
            ]
        }
    )
    adapter = OpenAICompatibleAdapter(
        config=OpenAICompatibleConfig(
            model="test-model",
            api_mode="chat",
            base_url="https://provider.example/v1/",
            api_key="secret",
            timeout=12,
        ),
        http_post=transport,
    )

    response = adapter.generate(
        messages=[ChatMessage(role="user", content="classify this document")]
    )

    assert response.content == "classification-json"
    call = transport.calls[0]
    assert call["url"] == "https://provider.example/v1/chat/completions"
    assert call["headers"]["Authorization"] == "Bearer secret"
    assert call["timeout"] == 12
    assert call["payload"] == {
        "model": "test-model",
        "messages": [
            {
                "role": "user",
                "content": "classify this document",
            }
        ],
    }
    assert "tools" not in call["payload"]


def test_responses_adapter_is_text_only() -> None:
    transport = RecordingTransport(
        response={
            "output": [
                {
                    "type": "message",
                    "content": [
                        {
                            "type": "output_text",
                            "text": "classification-json",
                        }
                    ],
                }
            ]
        }
    )
    adapter = OpenAICompatibleAdapter(
        config=OpenAICompatibleConfig(
            model="test-model",
            api_mode="responses",
            base_url="http://localhost:8080/v1",
            extra_headers={"X-Provider": "local"},
            extra_body={"temperature": 0},
        ),
        http_post=transport,
    )

    response = adapter.generate(
        messages=[
            ChatMessage(
                role="system",
                content="Only classify sanitized NAS metadata.",
            ),
            ChatMessage(role="user", content="classify this document"),
        ]
    )

    assert response.content == "classification-json"
    call = transport.calls[0]
    assert call["url"] == "http://localhost:8080/v1/responses"
    assert call["headers"]["X-Provider"] == "local"
    assert "Authorization" not in call["headers"]
    assert call["payload"] == {
        "model": "test-model",
        "input": [
            {
                "type": "message",
                "role": "system",
                "content": [
                    {
                        "type": "input_text",
                        "text": "Only classify sanitized NAS metadata.",
                    }
                ],
            },
            {
                "type": "message",
                "role": "user",
                "content": [
                    {
                        "type": "input_text",
                        "text": "classify this document",
                    }
                ],
            },
        ],
        "temperature": 0,
    }
    assert "tools" not in call["payload"]


def test_chat_message_rejects_generic_tool_role() -> None:
    with pytest.raises(ValueError):
        ChatMessage(role="tool", content="{}")  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        ChatMessage(  # type: ignore[call-arg]
            role="user",
            content="{}",
            tool_call_id="removed",
        )


@pytest.mark.parametrize(
    "reserved_field",
    [
        "model",
        "messages",
        "input",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "functions",
        "function_call",
    ],
)
def test_adapter_rejects_reserved_extra_body_fields(
    reserved_field: str,
) -> None:
    with pytest.raises(ValueError, match="保留字段"):
        OpenAICompatibleAdapter(
            config=OpenAICompatibleConfig(
                model="test-model",
                extra_body={reserved_field: []},
            )
        )


def test_openai_config_from_env() -> None:
    config = OpenAICompatibleConfig.from_env(
        env={
            "OPENAI_MODEL": "env-model",
            "OPENAI_API_MODE": "responses",
            "OPENAI_BASE_URL": "http://localhost:8000/v1",
            "OPENAI_API_KEY": "env-key",
        }
    )

    assert config.model == "env-model"
    assert config.api_mode == "responses"
    assert config.base_url == "http://localhost:8000/v1"
    assert config.api_key == "env-key"
