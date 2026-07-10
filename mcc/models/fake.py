from typing import Any

from mcc.models.base import (
    ChatMessage,
    ModelAdapter,
    ModelResponse,
)


class FakeModelAdapter(ModelAdapter):
    def __init__(
        self,
        responses: list[ModelResponse],
    ) -> None:
        self._responses = responses
        self._current_index = 0

    def generate(
        self,
        messages: list[ChatMessage],
        tools: list[dict[str, Any]],
    ) -> ModelResponse:
        if self._current_index >= len(self._responses):
            raise RuntimeError("FakeModelAdapter 没有更多预设响应。")

        response = self._responses[self._current_index]
        self._current_index += 1

        return response