import os
from collections.abc import Mapping
from pathlib import Path

from nas_governance.models.openai_compatible import (
    OpenAICompatibleAdapter,
    OpenAICompatibleConfig,
)

QWEN37_PLUS_MODEL = "qwen3.7-plus"
QWEN37_PLUS_RESPONSES_BASE_URL = (
    "https://llm-j6byztxd6dzjzfnl.cn-beijing.maas.aliyuncs.com"
    "/api/v2/apps/protocols/compatible-mode/v1"
)
QWEN37_PLUS_CHAT_BASE_URL = "https://coding.dashscope.aliyuncs.com/v1"
QWEN37_PLUS_BASE_URL = QWEN37_PLUS_RESPONSES_BASE_URL


def qwen37_plus_config(
    api_key: str | None = None,
    env: Mapping[str, str] | None = None,
    dotenv_path: str | Path | None = None,
) -> OpenAICompatibleConfig:
    source = qwen_env_source(env=env, dotenv_path=dotenv_path)
    api_mode = source.get("QWEN_API_MODE", "responses")
    if api_mode not in {"chat", "responses"}:
        raise ValueError("QWEN_API_MODE 必须是 chat 或 responses。")
    profile = api_mode.upper()
    default_base_url = (
        QWEN37_PLUS_CHAT_BASE_URL
        if api_mode == "chat"
        else QWEN37_PLUS_RESPONSES_BASE_URL
    )
    resolved_api_key = (
        api_key
        or source.get(f"QWEN_{profile}_API_KEY")
        or source.get("QWEN_API_KEY")
    )

    return OpenAICompatibleConfig(
        model=(
            source.get(f"QWEN_{profile}_MODEL")
            or source.get("QWEN_MODEL")
            or QWEN37_PLUS_MODEL
        ),
        api_mode=api_mode,  # type: ignore[arg-type]
        base_url=(
            source.get(f"QWEN_{profile}_BASE_URL")
            or source.get("QWEN_BASE_URL")
            or default_base_url
        ),
        api_key=resolved_api_key,
    )


def qwen37_plus_adapter(
    api_key: str | None = None,
) -> OpenAICompatibleAdapter:
    return OpenAICompatibleAdapter(
        config=qwen37_plus_config(api_key=api_key),
    )


def qwen_env_source(
    env: Mapping[str, str] | None = None,
    dotenv_path: str | Path | None = None,
) -> dict[str, str]:
    dotenv_values: dict[str, str] = {}
    if dotenv_path is not None:
        dotenv_values = read_dotenv(Path(dotenv_path))
    elif env is None:
        dotenv_values = read_dotenv(Path(".env"))

    return {
        **dotenv_values,
        **dict(env or os.environ),
    }


def read_dotenv(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}

    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line.removeprefix("export ").strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if (
            len(value) >= 2
            and value[0] == value[-1]
            and value[0] in {"'", '"'}
        ):
            value = value[1:-1]
        values[key] = value
    return values
