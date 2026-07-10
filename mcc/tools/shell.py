import subprocess
from dataclasses import dataclass


DANGEROUS_COMMANDS = [
    "rm -rf",
    "shutdown",
    "reboot",
    "mkfs",
    ":(){",
    "dd if=",
]

@dataclass
class ShellResult:
    command: str
    return_code: int
    stdout: str
    stderr: str


def run_shell(command: str, timeout: int = 30) -> ShellResult:
    for dangerous in DANGEROUS_COMMANDS:
        if dangerous in command:
            raise PermissionError(f"危险命令被拦截: {command}")

    result = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )

    return ShellResult(
        command=command,
        return_code=result.returncode,
        stdout=result.stdout,
        stderr=result.stderr,
    )