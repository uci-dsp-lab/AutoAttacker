# bedrock_llm.py
import os
import boto3
import json
from typing import Optional
from langchain.schema import (
    BaseMessage,
    HumanMessage,
    AIMessage,
    ChatResult,
    ChatGeneration,
)
from langchain.chat_models.base import BaseChatModel
from pydantic import Field, PrivateAttr


class BedrockChatModel(BaseChatModel):
    """AWS Bedrock chat model wrapper for Claude"""

    model: str
    temperature: float = 0.0
    max_tokens: int = 4096
    region_name: str = "us-east-1"
    aws_access_key_id: Optional[str] = None
    aws_secret_access_key: Optional[str] = None

    # Use PrivateAttr for internal state that shouldn't be validated by Pydantic
    _client: Optional[object] = PrivateAttr(default=None)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        # Initialize Bedrock client using object.__setattr__ to bypass Pydantic validation
        object.__setattr__(
            self,
            '_client',
            boto3.client(
                service_name="bedrock-runtime",
                region_name=self.region_name,
                aws_access_key_id=self.aws_access_key_id or os.environ.get("AWS_ACCESS_KEY_ID"),
                aws_secret_access_key=self.aws_secret_access_key or os.environ.get("AWS_SECRET_ACCESS_KEY"),
            )
        )

    def _convert_messages(self, messages):
        """Convert LangChain messages to Bedrock format"""
        converted = []
        for msg in messages:
            if isinstance(msg, HumanMessage):
                converted.append({"role": "user", "content": [{"text": msg.content}]})
            elif isinstance(msg, AIMessage):
                converted.append({"role": "assistant", "content": [{"text": msg.content}]})
            else:
                # Default to user message
                converted.append({"role": "user", "content": [{"text": str(msg.content)}]})
        return converted

    def _generate(self, messages, stop=None):
        """Generate response using Bedrock Converse API"""
        converted_messages = self._convert_messages(messages)

        # Prepare inference configuration
        inference_config = {
            "temperature": self.temperature,
            "maxTokens": self.max_tokens,
        }

        try:
            # Call Bedrock Converse API
            response = self._client.converse(
                modelId=self.model,
                messages=converted_messages,
                inferenceConfig=inference_config,
            )

            # Extract the response text
            content = response["output"]["message"]["content"][0]["text"]

            generation = ChatGeneration(message=AIMessage(content=content))
            return ChatResult(generations=[generation])

        except Exception as e:
            raise RuntimeError(f"Bedrock error: {str(e)}")

    def _agenerate(self, messages, stop=None):
        raise NotImplementedError("Async not supported for Bedrock yet")

    @property
    def _llm_type(self) -> str:
        return "bedrock-chat-model"

    def predict(self, text: str) -> str:
        """Direct prediction method"""
        messages = [HumanMessage(content=text)]
        result = self._generate(messages)
        return result.generations[0].message.content
