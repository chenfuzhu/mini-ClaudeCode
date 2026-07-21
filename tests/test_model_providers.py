from nas_governance.models.providers import (
    QWEN37_PLUS_BASE_URL,
    QWEN37_PLUS_CHAT_BASE_URL,
    QWEN37_PLUS_MODEL,
    QWEN37_PLUS_RESPONSES_BASE_URL,
    qwen37_plus_config,
)


def test_qwen37_plus_config_defaults_to_responses_endpoint() -> None:
    config = qwen37_plus_config(
        env={
            "QWEN_RESPONSES_API_KEY": "test-key",
        }
    )

    assert config.model == QWEN37_PLUS_MODEL
    assert config.api_mode == "responses"
    assert config.base_url == QWEN37_PLUS_BASE_URL
    assert config.base_url == QWEN37_PLUS_RESPONSES_BASE_URL
    assert config.api_key == "test-key"


def test_qwen37_plus_config_allows_env_overrides() -> None:
    config = qwen37_plus_config(
        env={
            "QWEN_CHAT_API_KEY": "test-key",
            "QWEN_MODEL": "custom-qwen",
            "QWEN_CHAT_BASE_URL": "http://localhost:8080/v1",
            "QWEN_API_MODE": "chat",
        }
    )

    assert config.model == "custom-qwen"
    assert config.api_mode == "chat"
    assert config.base_url == "http://localhost:8080/v1"
    assert config.api_key == "test-key"


def test_qwen37_plus_chat_mode_uses_chat_defaults() -> None:
    config = qwen37_plus_config(
        env={
            "QWEN_API_MODE": "chat",
            "QWEN_CHAT_API_KEY": "chat-key",
        }
    )

    assert config.model == QWEN37_PLUS_MODEL
    assert config.api_mode == "chat"
    assert config.base_url == QWEN37_PLUS_CHAT_BASE_URL
    assert config.api_key == "chat-key"


def test_qwen37_plus_switch_keeps_profiles_separate() -> None:
    env = {
        "QWEN_API_MODE": "responses",
        "QWEN_RESPONSES_API_KEY": "responses-key",
        "QWEN_RESPONSES_BASE_URL": "http://responses.local/v1",
        "QWEN_CHAT_API_KEY": "chat-key",
        "QWEN_CHAT_BASE_URL": "http://chat.local/v1",
    }

    responses_config = qwen37_plus_config(env=env)
    chat_config = qwen37_plus_config(
        env={**env, "QWEN_API_MODE": "chat"},
    )

    assert responses_config.api_mode == "responses"
    assert responses_config.base_url == "http://responses.local/v1"
    assert responses_config.api_key == "responses-key"
    assert chat_config.api_mode == "chat"
    assert chat_config.base_url == "http://chat.local/v1"
    assert chat_config.api_key == "chat-key"


def test_qwen37_plus_explicit_api_key_wins() -> None:
    config = qwen37_plus_config(
        api_key="explicit-key",
        env={
            "QWEN_RESPONSES_API_KEY": "env-key",
        },
    )

    assert config.api_key == "explicit-key"


def test_qwen37_plus_config_reads_dotenv_fallback(tmp_path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "\n".join([
            "QWEN_RESPONSES_API_KEY=dotenv-key",
            "export QWEN_MODEL=dotenv-model",
            'QWEN_RESPONSES_BASE_URL="http://dotenv.local/v1"',
        ]),
        encoding="utf-8",
    )

    config = qwen37_plus_config(env={}, dotenv_path=dotenv)

    assert config.model == "dotenv-model"
    assert config.base_url == "http://dotenv.local/v1"
    assert config.api_key == "dotenv-key"


def test_qwen37_plus_env_overrides_dotenv(tmp_path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text("QWEN_RESPONSES_API_KEY=dotenv-key\n", encoding="utf-8")

    config = qwen37_plus_config(
        env={"QWEN_RESPONSES_API_KEY": "env-key"},
        dotenv_path=dotenv,
    )

    assert config.api_key == "env-key"


def test_qwen37_plus_rejects_invalid_api_mode() -> None:
    try:
        qwen37_plus_config(
            env={
                "QWEN_API_KEY": "test-key",
                "QWEN_API_MODE": "invalid",
            }
        )
    except ValueError as exc:
        assert "QWEN_API_MODE" in str(exc)
    else:
        raise AssertionError("Expected invalid QWEN_API_MODE to fail.")
