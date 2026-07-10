from pydantic import BaseModel, ConfigDict, Field


class ToolArgs(BaseModel):
    """Base model shared by all tool argument schemas."""

    # 不允许模型传入 Schema 中不存在的字段
    model_config = ConfigDict(extra="forbid")


class ReadFileArgs(ToolArgs):
    path: str = Field(
        description="需要读取的文本文件路径。",
    )


class ListFilesArgs(ToolArgs):
    root: str = Field(
        default=".",
        description="需要扫描的根目录。",
    )

    max_depth: int = Field(
        default=3,
        ge=1,
        le=10,
        description="最大扫描深度，范围为 1 到 10。",
    )


class ShellArgs(ToolArgs):
    command: str = Field(
        description="需要执行的 Shell 命令。",
    )

    timeout: int = Field(
        default=30,
        ge=1,
        le=120,
        description="命令超时时间，单位为秒，范围为 1 到 120。",
    )

class WriteFileArgs(ToolArgs):
    path: str = Field(
        description="需要写入的项目内文件路径。",
    )

    content: str = Field(
        description="需要写入文件的完整 UTF-8 文本内容。",
    )