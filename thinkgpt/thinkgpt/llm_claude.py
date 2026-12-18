# thinkgpt/llm_claude.py

from typing import List
from docarray import DocumentArray
from thinkgpt.memory import MemoryMixin, ExecuteWithContextChain
from thinkgpt.abstract import AbstractMixin, AbstractChain
from thinkgpt.condition import ConditionMixin, ConditionChain
from thinkgpt.refine import RefineMixin, RefineChain
from thinkgpt.gpt_select import SelectChain, SelectMixin
from thinkgpt.infer import InferMixin, InferChain
from thinkgpt.summarize import SummarizeMixin, SummarizeChain

from thinkgpt.bedrock_llm import BedrockChatModel


class ThinkGPT_Claude(
    MemoryMixin, AbstractMixin, RefineMixin, ConditionMixin,
    SelectMixin, InferMixin, SummarizeMixin
):
    """ThinkGPT wrapper for AWS Bedrock Claude models"""

    def __init__(
        self,
        model_name: str,
        aws_access_key_id: str = None,
        aws_secret_access_key: str = None,
        region_name: str = "us-east-1",
        temp=0.0,
        memory=None,
        execute_with_context_chain=None,
        abstract_chain=None,
        refine_chain=None,
        condition_chain=None,
        select_chain=None,
        infer_chain=None,
        summarize_chain=None,
        verbose=True,
        **kwargs
    ):

        # -------------------------------
        # Required fields for ThinkGPT
        # -------------------------------
        self.model_name = model_name
        self.temperature = temp
        self.aws_access_key_id = aws_access_key_id
        self.aws_secret_access_key = aws_secret_access_key
        self.region_name = region_name

        # -------------------------------
        # Create Bedrock-based model
        # -------------------------------
        self.openai = BedrockChatModel(
            model=model_name,
            temperature=temp,
            region_name=region_name,
            aws_access_key_id=aws_access_key_id,
            aws_secret_access_key=aws_secret_access_key,
            max_tokens=4096
        )

        # -------------------------------
        # MemoryMixin basic structure
        # -------------------------------
        self.memory = memory or DocumentArray()

        # -------------------------------
        # Initialize ThinkGPT chains (using Bedrock model)
        # -------------------------------
        self.execute_with_context_chain = execute_with_context_chain or ExecuteWithContextChain(
            llm=self.openai, verbose=verbose
        )
        self.abstract_chain = abstract_chain or AbstractChain(llm=self.openai, verbose=verbose)
        self.refine_chain = refine_chain or RefineChain(llm=self.openai, verbose=verbose)
        self.condition_chain = condition_chain or ConditionChain(llm=self.openai, verbose=verbose)
        self.select_chain = select_chain or SelectChain(llm=self.openai, verbose=verbose)
        self.infer_chain = infer_chain or InferChain(llm=self.openai, verbose=verbose)
        self.summarize_chain = summarize_chain or SummarizeChain(llm=self.openai, verbose=verbose)

        self.mem_cnt = 0

    def memorize(self, concept):
        return

    def generate(self, prompts, stop=None, remember=0):
        if len(prompts) > 1:
            raise Exception("only works for a single prompt")
        prompt = prompts[0][0]

        # Ask the Claude model via Bedrock
        result = self.openai.predict(prompt)

        from langchain.schema import LLMResult, Generation
        return LLMResult(generations=[[Generation(text=result)]])

    def predict(self, prompt: str, stop=None, remember=0):
        return self.generate([[prompt]], remember=remember).generations[0][0].text
