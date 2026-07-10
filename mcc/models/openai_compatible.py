import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from mcc.models.base import ChatMessage, ModelAdapter, ModelResponse
from mcc.runtime.types import ToolCall


ApiMode = Literal["chat", "responses"]
JsonDict = dict[str, Any]
HttpPost = Callable[[str, dict[str, str], JsonDict, float], JsonDict]


@dataclass
class OpenAICompatibleConfig:
    model: str
    api_mode: ApiMode = "chat"
    base_url: str = "https://api.openai.com/v1"
    api_key: str | None = None
    timeout: float = 60.0
    extra_headers: dict[str, str] = field(default_factory=dict)
    extra_body: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_env(
        cls,
        model: str | None = None,
        api_mode: ApiMode | None = None,
        env: Mapping[str, str] | None = None,
    ) -> "OpenAICompatibleConfig":
        source = env or os.environ
        resolved_model = model or source.get("OPENAI_MODEL")
        if not resolved_model:
            raise ValueError("缺少模型名称，请传入 model 或设置 OPENAI_MODEL。")

        raw_mode = api_mode or source.get("OPENAI_API_MODE", "chat")
        if raw_mode not in {"chat", "responses"}:
            raise ValueError("OPENAI_API_MODE 必须是 chat 或 responses。")

        return cls(
            model=resolved_model,
            api_mode=raw_mode,  # type: ignore[arg-type]
            base_url=source.get("OPENAI_BASE_URL", cls.base_url),
            api_key=source.get("OPENAI_API_KEY"),
        )


class OpenAICompatibleAdapter(ModelAdapter):
    """Model adapter for OpenAI-compatible Chat and Responses APIs."""

    def __init__(
        self,
        config: OpenAICompatibleConfig,
        http_post: HttpPost | None = None,
    ) -> None:
        if config.api_mode not in {"chat", "responses"}:
            raise ValueError("api_mode 必须是 chat 或 responses。")

        self._config = config
        self._http_post = http_post or self._post_json

    @classmethod
    def from_env(
        cls,
        model: str | None = None,
        api_mode: ApiMode | None = None,
    ) -> "OpenAICompatibleAdapter":
        return cls(
            config=OpenAICompatibleConfig.from_env(
                model=model,
                api_mode=api_mode,
            )
        )

    def generate(
        self,
        messages: list[ChatMessage],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        if self._config.api_mode == "chat":
            return self._generate_chat(messages, tools)

        return self._generate_responses(messages, tools)

    def _generate_chat(
        self,
        messages: list[ChatMessage],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        payload: JsonDict = {
            "model": self._config.model,
            "messages": [
                chat_message_to_payload(message)
                for message in messages
            ],
        }
        if tools:
            payload["tools"] = [
                tool_to_chat_tool(tool)
                for tool in tools
            ]

        payload.update(self._config.extra_body)
        response = self._http_post(
            self._url("/chat/completions"),
            self._headers(),
            payload,
            self._config.timeout,
        )
        return parse_chat_response(response)

    def _generate_responses(
        self,
        messages: list[ChatMessage],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        payload: JsonDict = {
            "model": self._config.model,
            "input": [
                responses_input_to_payload(message)
                for message in messages
            ],
        }
        if tools:
            payload["tools"] = [
                tool_to_responses_tool(tool)
                for tool in tools
            ]

        payload.update(self._config.extra_body)
        response = self._http_post(
            self._url("/responses"),
            self._headers(),
            payload,
            self._config.timeout,
        )
        return parse_responses_response(response)

    def _url(self, path: str) -> str:
        return f"{self._config.base_url.rstrip('/')}{path}"

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            **self._config.extra_headers,
        }
        if self._config.api_key:
            headers["Authorization"] = f"Bearer {self._config.api_key}"
        return headers

    def _post_json(
        self,
        url: str,
        headers: dict[str, str],
        payload: JsonDict,
        timeout: float,
    ) -> JsonDict:
        request = urllib.request.Request(
            url=url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"模型接口请求失败: HTTP {exc.code}: {body}"
            ) from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"模型接口连接失败: {exc.reason}") from exc

        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"模型接口返回非 JSON 内容: {raw[:200]}") from exc

        if not isinstance(loaded, dict):
            raise RuntimeError("模型接口返回的 JSON 顶层不是对象。")

        return loaded


def chat_message_to_payload(message: ChatMessage) -> JsonDict:
    payload: JsonDict = {
        "role": message.role,
        "content": message.content,
    }
    if message.name:
        payload["name"] = message.name
    if message.role == "tool" and message.tool_call_id:
        payload["tool_call_id"] = message.tool_call_id
    return payload


def responses_input_to_payload(message: ChatMessage) -> JsonDict:
    if message.role == "tool":
        if not message.tool_call_id:
            raise ValueError("Responses API 的 tool 消息必须提供 tool_call_id。")
        return {
            "type": "function_call_output",
            "call_id": message.tool_call_id,
            "output": message.content,
        }

    return {
        "type": "message",
        "role": message.role,
        "content": [
            {
                "type": "input_text",
                "text": message.content,
            }
        ],
    }


def tool_to_chat_tool(tool: dict[str, Any]) -> JsonDict:
    if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
        return dict(tool)

    function = {
        "name": tool["name"],
        "description": tool.get("description", ""),
        "parameters": tool.get(
            "parameters",
            {
                "type": "object",
                "properties": {},
            },
        ),
    }
    if "strict" in tool:
        function["strict"] = tool["strict"]

    return {
        "type": "function",
        "function": function,
    }


def tool_to_responses_tool(tool: dict[str, Any]) -> JsonDict:
    if tool.get("type") == "function" and "name" in tool:
        return dict(tool)

    function = tool.get("function")
    if isinstance(function, dict):
        source = function
    else:
        source = tool

    payload: JsonDict = {
        "type": "function",
        "name": source["name"],
        "description": source.get("description", ""),
        "parameters": source.get(
            "parameters",
            {
                "type": "object",
                "properties": {},
            },
        ),
    }
    if "strict" in source:
        payload["strict"] = source["strict"]
    return payload


def parse_chat_response(response: JsonDict) -> ModelResponse:
    choices = response.get("choices")
    if not isinstance(choices, list) or not choices:
        raise RuntimeError("Chat API 响应缺少 choices。")

    choice = choices[0]
    message = choice.get("message", {})
    content = content_to_text(message.get("content"))
    tool_calls = [
        parse_chat_tool_call(raw_tool_call)
        for raw_tool_call in message.get("tool_calls") or []
    ]

    legacy_function_call = message.get("function_call")
    if not tool_calls and isinstance(legacy_function_call, dict):
        tool_calls.append(
            ToolCall(
                call_id="function_call",
                name=str(legacy_function_call.get("name", "")),
                arguments=parse_arguments(
                    legacy_function_call.get("arguments", "{}")
                ),
            )
        )

    return ModelResponse(
        content=content,
        tool_calls=tool_calls,
        finish_reason="tool_calls"
        if tool_calls or choice.get("finish_reason") in {"tool_calls", "function_call"}
        else "stop",
    )


def parse_responses_response(response: JsonDict) -> ModelResponse:
    output_items = response.get("output") or []
    if not isinstance(output_items, list):
        raise RuntimeError("Responses API 响应 output 字段不是数组。")

    content_parts: list[str] = []
    tool_calls: list[ToolCall] = []

    for item in output_items:
        if not isinstance(item, dict):
            continue

        item_type = item.get("type")
        if item_type == "message":
            content_parts.extend(extract_response_message_text(item))
        elif item_type == "function_call":
            tool_calls.append(
                ToolCall(
                    call_id=str(item.get("call_id") or item.get("id") or ""),
                    name=str(item.get("name", "")),
                    arguments=parse_arguments(item.get("arguments", "{}")),
                )
            )
        elif item_type == "custom_tool_call":
            tool_calls.append(
                ToolCall(
                    call_id=str(item.get("call_id") or item.get("id") or ""),
                    name=str(item.get("name", "")),
                    arguments=parse_arguments(item.get("input", "{}")),
                )
            )

    return ModelResponse(
        content="\n".join(part for part in content_parts if part) or None,
        tool_calls=tool_calls,
        finish_reason="tool_calls" if tool_calls else "stop",
    )


def parse_chat_tool_call(raw_tool_call: dict[str, Any]) -> ToolCall:
    function = raw_tool_call.get("function") or {}
    return ToolCall(
        call_id=str(raw_tool_call.get("id", "")),
        name=str(function.get("name", "")),
        arguments=parse_arguments(function.get("arguments", "{}")),
    )


def extract_response_message_text(item: dict[str, Any]) -> list[str]:
    content = item.get("content") or []
    if not isinstance(content, list):
        return []

    parts: list[str] = []
    for part in content:
        if not isinstance(part, dict):
            continue
        if part.get("type") == "output_text":
            parts.append(str(part.get("text", "")))
        elif part.get("type") == "refusal":
            parts.append(str(part.get("refusal", "")))
    return parts


def content_to_text(content: Any) -> str | None:
    if content is None:
        return None
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and "text" in item:
                parts.append(str(item["text"]))
        return "\n".join(parts) if parts else None
    return str(content)


def parse_arguments(arguments: Any) -> dict[str, Any]:
    if isinstance(arguments, dict):
        return arguments
    if arguments is None or arguments == "":
        return {}
    if not isinstance(arguments, str):
        return {"__raw_arguments": arguments}

    try:
        parsed = json.loads(arguments)
    except json.JSONDecodeError:
        return {"__raw_arguments": arguments}

    if isinstance(parsed, dict):
        return parsed

    return {"__raw_arguments": parsed}
