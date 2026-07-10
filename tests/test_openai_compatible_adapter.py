from typing import Any

import pytest

from mcc.models.base import ChatMessage
from mcc.models.openai_compatible import (
    OpenAICompatibleAdapter,
    OpenAICompatibleConfig,
    parse_arguments,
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


def test_chat_adapter_posts_chat_completion_payload_and_parses_text() -> None:
    transport = RecordingTransport(
        response={
            "choices": [
                {
                    "message": {
                        "content": "hello",
                    },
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
        messages=[
            ChatMessage(
                role="user",
                content="hi",
            )
        ],
        tools=[
            {
                "name": "search_documents",
                "description": "Search docs.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                        }
                    },
                    "required": ["query"],
                },
            }
        ],
    )

    assert response.content == "hello"
    assert response.finish_reason == "stop"
    call = transport.calls[0]
    assert call["url"] == "https://provider.example/v1/chat/completions"
    assert call["headers"]["Authorization"] == "Bearer secret"
    assert call["timeout"] == 12
    assert call["payload"]["model"] == "test-model"
    assert call["payload"]["messages"] == [
        {
            "role": "user",
            "content": "hi",
        }
    ]
    assert call["payload"]["tools"][0] == {
        "type": "function",
        "function": {
            "name": "search_documents",
            "description": "Search docs.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                    }
                },
                "required": ["query"],
            },
        },
    }


def test_chat_adapter_parses_tool_calls() -> None:
    transport = RecordingTransport(
        response={
            "choices": [
                {
                    "message": {
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call-1",
                                "type": "function",
                                "function": {
                                    "name": "scan_files",
                                    "arguments": "{\"root\":\"00_raw_import\"}",
                                },
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ]
        }
    )
    adapter = OpenAICompatibleAdapter(
        config=OpenAICompatibleConfig(
            model="test-model",
            api_mode="chat",
        ),
        http_post=transport,
    )

    response = adapter.generate(messages=[], tools=[])

    assert response.finish_reason == "tool_calls"
    assert len(response.tool_calls) == 1
    assert response.tool_calls[0].call_id == "call-1"
    assert response.tool_calls[0].name == "scan_files"
    assert response.tool_calls[0].arguments == {
        "root": "00_raw_import",
    }


def test_responses_adapter_posts_responses_payload_and_parses_text_and_tool_call() -> None:
    transport = RecordingTransport(
        response={
            "output": [
                {
                    "type": "message",
                    "content": [
                        {
                            "type": "output_text",
                            "text": "I will search.",
                        }
                    ],
                },
                {
                    "type": "function_call",
                    "call_id": "call-2",
                    "name": "search_documents",
                    "arguments": "{\"query\":\"合同\"}",
                },
            ]
        }
    )
    adapter = OpenAICompatibleAdapter(
        config=OpenAICompatibleConfig(
            model="test-model",
            api_mode="responses",
            base_url="http://localhost:8080/v1",
            extra_headers={
                "X-Provider": "local",
            },
            extra_body={
                "temperature": 0,
            },
        ),
        http_post=transport,
    )

    response = adapter.generate(
        messages=[
            ChatMessage(
                role="developer",
                content="Only use sanitized metadata.",
            ),
            ChatMessage(
                role="user",
                content="找合同",
            ),
            ChatMessage(
                role="tool",
                tool_call_id="call-old",
                content="{\"ok\":true}",
            ),
        ],
        tools=[
            {
                "type": "function",
                "function": {
                    "name": "search_documents",
                    "description": "Search docs.",
                    "parameters": {
                        "type": "object",
                    },
                },
            }
        ],
    )

    assert response.content == "I will search."
    assert response.finish_reason == "tool_calls"
    assert response.tool_calls[0].call_id == "call-2"
    assert response.tool_calls[0].name == "search_documents"
    assert response.tool_calls[0].arguments == {
        "query": "合同",
    }

    call = transport.calls[0]
    assert call["url"] == "http://localhost:8080/v1/responses"
    assert call["headers"]["X-Provider"] == "local"
    assert "Authorization" not in call["headers"]
    assert call["payload"]["temperature"] == 0
    assert call["payload"]["input"] == [
        {
            "type": "message",
            "role": "developer",
            "content": [
                {
                    "type": "input_text",
                    "text": "Only use sanitized metadata.",
                }
            ],
        },
        {
            "type": "message",
            "role": "user",
            "content": [
                {
                    "type": "input_text",
                    "text": "找合同",
                }
            ],
        },
        {
            "type": "function_call_output",
            "call_id": "call-old",
            "output": "{\"ok\":true}",
        },
    ]
    assert call["payload"]["tools"] == [
        {
            "type": "function",
            "name": "search_documents",
            "description": "Search docs.",
            "parameters": {
                "type": "object",
            },
        }
    ]


def test_responses_tool_message_requires_tool_call_id() -> None:
    adapter = OpenAICompatibleAdapter(
        config=OpenAICompatibleConfig(
            model="test-model",
            api_mode="responses",
        ),
        http_post=RecordingTransport(response={"output": []}),
    )

    with pytest.raises(ValueError, match="tool_call_id"):
        adapter.generate(
            messages=[
                ChatMessage(
                    role="tool",
                    content="{}",
                )
            ],
            tools=[],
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


def test_parse_arguments_preserves_invalid_json_as_raw() -> None:
    assert parse_arguments("not-json") == {
        "__raw_arguments": "not-json",
    }
