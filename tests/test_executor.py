from typing import Any

from pydantic import BaseModel

from mcc.runtime.executor import ToolExecutor
from mcc.runtime.permissions import (
    PermissionDecision,
    PermissionPolicy,
)
from mcc.runtime.types import ToolCall
from mcc.tools.registry import ToolRegistry


class EchoArgs(BaseModel):
    value: str


def echo(value: str) -> dict[str, str]:
    return {"value": value}


class FixedPolicy(PermissionPolicy):
    def __init__(self, decision: PermissionDecision) -> None:
        self._decision = decision

    def evaluate(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> PermissionDecision:
        return self._decision


def create_echo_registry() -> ToolRegistry:
    registry = ToolRegistry()

    registry.register(
        name="echo",
        description="Return the received value.",
        func=echo,
        args_model=EchoArgs,
    )

    return registry


def test_executor_runs_allowed_tool() -> None:
    registry = create_echo_registry()

    executor = ToolExecutor(
        registry=registry,
        permission_policy=FixedPolicy(
            PermissionDecision.ALLOW
        ),
    )

    call = ToolCall(
        call_id="call-001",
        name="echo",
        arguments={"value": "hello"},
    )

    result = executor.execute(call)

    assert result.call_id == "call-001"
    assert result.tool_name == "echo"
    assert result.status == "success"
    assert result.output == {"value": "hello"}
    assert result.error is None


def test_executor_runs_approved_tool() -> None:
    registry = create_echo_registry()

    executor = ToolExecutor(
        registry=registry,
        permission_policy=FixedPolicy(
            PermissionDecision.ASK
        ),
        approval_handler=lambda call: True,
    )

    call = ToolCall(
        call_id="call-002",
        name="echo",
        arguments={"value": "approved"},
    )

    result = executor.execute(call)

    assert result.status == "success"
    assert result.output == {"value": "approved"}


def test_executor_denies_rejected_tool() -> None:
    def must_not_run(value: str) -> str:
        raise AssertionError("被拒绝的工具不应该执行")

    registry = ToolRegistry()

    registry.register(
        name="must_not_run",
        description="This tool must not be executed.",
        func=must_not_run,
        args_model=EchoArgs,
    )

    executor = ToolExecutor(
        registry=registry,
        permission_policy=FixedPolicy(
            PermissionDecision.ASK
        ),
        approval_handler=lambda call: False,
    )

    call = ToolCall(
        call_id="call-003",
        name="must_not_run",
        arguments={"value": "blocked"},
    )

    result = executor.execute(call)

    assert result.status == "denied"
    assert result.output is None
    assert result.error == "用户拒绝了工具调用。"


def test_executor_does_not_run_denied_tool() -> None:
    def must_not_run(value: str) -> str:
        raise AssertionError("DENY 状态下工具不应该执行")

    registry = ToolRegistry()

    registry.register(
        name="must_not_run",
        description="This tool must not be executed.",
        func=must_not_run,
        args_model=EchoArgs,
    )

    executor = ToolExecutor(
        registry=registry,
        permission_policy=FixedPolicy(
            PermissionDecision.DENY
        ),
    )

    call = ToolCall(
        call_id="call-004",
        name="must_not_run",
        arguments={"value": "blocked"},
    )

    result = executor.execute(call)

    assert result.status == "denied"
    assert result.output is None
    assert result.error == "工具调用被权限策略拒绝。"


def test_executor_converts_tool_exception_to_error() -> None:
    def failing_tool(value: str) -> str:
        raise RuntimeError(f"执行失败: {value}")

    registry = ToolRegistry()

    registry.register(
        name="failing_tool",
        description="Always raises an error.",
        func=failing_tool,
        args_model=EchoArgs,
    )

    executor = ToolExecutor(
        registry=registry,
        permission_policy=FixedPolicy(
            PermissionDecision.ALLOW
        ),
    )

    call = ToolCall(
        call_id="call-005",
        name="failing_tool",
        arguments={"value": "boom"},
    )

    result = executor.execute(call)

    assert result.status == "error"
    assert result.output is None
    assert result.error == "执行失败: boom"