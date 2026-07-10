from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ToolCall(BaseModel):
    """A request to execute one registered tool."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolResult(BaseModel):
    """The normalized result of one tool execution."""

    call_id: str
    tool_name: str
    status: Literal["success", "error", "denied"]
    output: Any | None = None
    error: str | None = None