from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import BaseModel, Field

from mcc.runtime.types import ToolCall


class ChatMessage(BaseModel):
    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str
    name: str | None = None
    tool_call_id: str | None = None


class ModelResponse(BaseModel):
    content: str | None = None
    tool_calls: list[ToolCall] = Field(default_factory=list)
    finish_reason: Literal["stop", "tool_calls"]


class ModelAdapter(ABC):
    @abstractmethod
    def generate(
        self,
        messages: list[ChatMessage],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        """Generate one model response."""
        raise NotImplementedError
