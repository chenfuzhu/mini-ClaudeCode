from dataclasses import asdict, is_dataclass
from typing import Any, Callable

from pydantic import BaseModel

from mcc.runtime.permissions import (
    PermissionDecision,
    PermissionPolicy,
)
from mcc.runtime.types import ToolCall, ToolResult
from mcc.tools.registry import ToolRegistry


ApprovalHandler = Callable[[ToolCall], bool]


class ToolExecutor:
    def __init__(
        self,
        registry: ToolRegistry,
        permission_policy: PermissionPolicy,
        approval_handler: ApprovalHandler | None = None,
    ) -> None:
        self._registry = registry
        self._permission_policy = permission_policy
        self._approval_handler = approval_handler

    def execute(self, call: ToolCall) -> ToolResult:
        decision = self._permission_policy.evaluate(
            tool_name=call.name,
            arguments=call.arguments,
        )

        if decision == PermissionDecision.DENY:
            return ToolResult(
                call_id=call.call_id,
                tool_name=call.name,
                status="denied",
                error="工具调用被权限策略拒绝。",
            )

        if decision == PermissionDecision.ASK:
            if self._approval_handler is None:
                return ToolResult(
                    call_id=call.call_id,
                    tool_name=call.name,
                    status="denied",
                    error="工具调用需要用户确认，但没有确认处理器。",
                )

            approved = self._approval_handler(call)

            if not approved:
                return ToolResult(
                    call_id=call.call_id,
                    tool_name=call.name,
                    status="denied",
                    error="用户拒绝了工具调用。",
                )

        try:
            result = self._registry.run(
                name=call.name,
                args=call.arguments,
            )
        except Exception as exc:
            return ToolResult(
                call_id=call.call_id,
                tool_name=call.name,
                status="error",
                error=str(exc),
            )

        return ToolResult(
            call_id=call.call_id,
            tool_name=call.name,
            status="success",
            output=self._normalize_output(result),
        )

    def _normalize_output(self, result: Any) -> Any:
        if isinstance(result, BaseModel):
            return result.model_dump()

        if is_dataclass(result) and not isinstance(result, type):
            return asdict(result)

        return result