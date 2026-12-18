# openrouter_llm.py
import requests
from langchain.schema import (
    BaseMessage,
    HumanMessage,
    AIMessage,
    ChatResult,
    ChatGeneration,
)
from langchain.chat_models.base import BaseChatModel

class OpenRouterChatModel(BaseChatModel):

    model: str
    api_key: str
    temperature: float = 0.0
    max_tokens: int = 2048

    base_url: str = "https://openrouter.ai/api/v1/chat/completions"

    def _convert_messages(self, messages):
        converted = []
        for msg in messages:
            if isinstance(msg, HumanMessage):
                converted.append({"role": "user", "content": msg.content})
            elif isinstance(msg, AIMessage):
                converted.append({"role": "assistant", "content": msg.content})
            else:
                converted.append({"role": "user", "content": msg.content})
        return converted

    def _generate(self, messages, stop=None):
        payload = {
            "model": self.model,
            "messages": self._convert_messages(messages),
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "HTTP-Referer": "http://localhost",
            "X-Title": "ThinkGPT-Qwen",
        }

        response = requests.post(self.base_url, json=payload, headers=headers)

        if response.status_code != 200:
            raise RuntimeError(f"OpenRouter error: {response.text}")

        result = response.json()
        content = result["choices"][0]["message"]["content"]

        generation = ChatGeneration(message=AIMessage(content=content))
        return ChatResult(generations=[generation])

    def _agenerate(self, messages, stop=None):
        raise NotImplementedError("Async not supported")

    @property
    def _llm_type(self) -> str:
        return "openrouter-chat-model"
