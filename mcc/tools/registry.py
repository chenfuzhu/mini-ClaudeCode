from dataclasses import dataclass
from typing import Any, Callable

from pydantic import BaseModel

from mcc.tools.list_files import list_files
from mcc.tools.read_file import read_file
from mcc.tools.schemas import (
    ListFilesArgs,
    ReadFileArgs,
    ShellArgs,
    WriteFileArgs,
)
from mcc.tools.shell import run_shell
from mcc.tools.write_file import write_file


@dataclass
class ToolDefinition:
    name: str
    description: str
    func: Callable[..., Any]
    args_model: type[BaseModel]


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(
        self,
        name: str,
        description: str,
        func: Callable[..., Any],
        args_model: type[BaseModel],
    ) -> None:
        if name in self._tools:
            raise ValueError(f"工具已经注册: {name}")

        self._tools[name] = ToolDefinition(
            name=name,
            description=description,
            func=func,
            args_model=args_model,
        )

    def get(self, name: str) -> ToolDefinition:
        if name not in self._tools:
            raise ValueError(f"未知工具: {name}")

        return self._tools[name]

    def list_tools(self) -> list[ToolDefinition]:
        return list(self._tools.values())

    def run(
        self,
        name: str,
        args: dict[str, Any] | None = None,
    ) -> Any:
        tool = self.get(name)

        # 第一步：使用对应的 Pydantic 模型校验外部参数
        validated_args = tool.args_model.model_validate(args or {})

        # 第二步：将验证后的模型对象转换为字典
        arguments = validated_args.model_dump()

        # 第三步：使用 ** 把字典展开为关键字参数
        return tool.func(**arguments)

    def as_model_tools(self) -> list[dict[str, Any]]:
        """Return model-facing tool definitions and JSON Schemas."""
        return [
            {
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.args_model.model_json_schema(),
            }
            for tool in self.list_tools()
        ]


def create_default_registry(*, include_shell: bool = False) -> ToolRegistry:
    """Create the model-facing registry.

    Generic shell access is deliberately excluded by default. Human operators
    may still use the explicit ``mcc shell`` command, but a future agent loop
    must opt in and provide an OS-level sandbox before exposing it to a model.
    """
    registry = ToolRegistry()

    registry.register(
        name="read_file",
        description="Read a text file and return its content.",
        func=read_file,
        args_model=ReadFileArgs,
    )

    registry.register(
        name="list_files",
        description="List files in a directory, ignoring common noisy folders.",
        func=list_files,
        args_model=ListFilesArgs,
    )

    if include_shell:
        registry.register(
            name="shell",
            description=(
                "Run a human-approved shell command. This is not a sandbox."
            ),
            func=run_shell,
            args_model=ShellArgs,
        )

    registry.register(
        name="write_file",
        description=(
            "Create or overwrite a UTF-8 text file inside "
            "the current workspace."
        ),
        func=write_file,
        args_model=WriteFileArgs,
    )

    return registry
