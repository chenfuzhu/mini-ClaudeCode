from abc import ABC, abstractmethod
from typing import Literal

from pydantic import BaseModel, ConfigDict


class ChatMessage(BaseModel):
    """One text-only message used by NAS classification prompts."""

    model_config = ConfigDict(extra="forbid")

    role: Literal["system", "user"]
    content: str


class ModelResponse(BaseModel):
    """Text response consumed by the NAS classification pipeline."""

    model_config = ConfigDict(extra="forbid")

    content: str | None = None


class ModelAdapter(ABC):
    """Text-only model boundary for NAS classification and naming."""

    @abstractmethod
    def generate(
        self,
        messages: list[ChatMessage],
    ) -> ModelResponse:
        """Generate one NAS classification response."""
        raise NotImplementedError
