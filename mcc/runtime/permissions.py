from enum import Enum
from typing import Any

from mcc.utils.paths import resolve_workspace_path


class PermissionDecision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


DANGEROUS_SHELL_PATTERNS = {
    "rm -rf",
    "shutdown",
    "reboot",
    "mkfs",
    "dd if=",
    ":(){",
}


class PermissionPolicy:
    """Decide whether a tool call is allowed, denied, or needs approval."""

    def evaluate(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> PermissionDecision:
        # 只读工具仅允许访问当前工作区。
        if tool_name == "read_file":
            path = str(arguments.get("path", ""))
            try:
                resolve_workspace_path(path)
            except PermissionError:
                return PermissionDecision.DENY
            return PermissionDecision.ALLOW

        if tool_name == "list_files":
            root = str(arguments.get("root", "."))
            try:
                resolve_workspace_path(root)
            except PermissionError:
                return PermissionDecision.DENY
            return PermissionDecision.ALLOW

        # 写文件：项目内路径需要确认
        if tool_name == "write_file":
            path = str(arguments.get("path", ""))

            try:
                resolve_workspace_path(path)
            except PermissionError:
                return PermissionDecision.DENY

            return PermissionDecision.ASK

        # Shell：危险命令拒绝，普通命令需要确认
        if tool_name == "shell":
            command = str(arguments.get("command", ""))

            if self._is_dangerous_shell(command):
                return PermissionDecision.DENY

            return PermissionDecision.ASK

        # 其他未知工具默认拒绝
        return PermissionDecision.DENY

    def _is_dangerous_shell(self, command: str) -> bool:
        normalized_command = command.lower().strip()

        return any(
            pattern in normalized_command
            for pattern in DANGEROUS_SHELL_PATTERNS
        )
