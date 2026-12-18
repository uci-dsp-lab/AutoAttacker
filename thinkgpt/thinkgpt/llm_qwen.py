# thinkgpt/llm_qwen.py

from typing import List
from docarray import DocumentArray
from thinkgpt.memory import MemoryMixin, ExecuteWithContextChain
from thinkgpt.abstract import AbstractMixin, AbstractChain
from thinkgpt.condition import ConditionMixin, ConditionChain
from thinkgpt.refine import RefineMixin, RefineChain
from thinkgpt.gpt_select import SelectChain, SelectMixin
from thinkgpt.infer import InferMixin, InferChain
from thinkgpt.summarize import SummarizeMixin, SummarizeChain

from thinkgpt.openrouter_llm import OpenRouterChatModel


class ThinkGPT_Qwen(
    MemoryMixin, AbstractMixin, RefineMixin, ConditionMixin,
    SelectMixin, InferMixin, SummarizeMixin
):
    """ThinkGPT wrapper for OpenRouter(Qwen)"""

    def __init__(
        self,
        model_name: str,
        openrouter_api_key: str,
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
        # 🔥 중요: ThinkGPT가 참조하는 필드들
        # -------------------------------
        self.model_name = model_name          # Autoattacker가 필요함
        self.temperature = temp               # 체인에서도 필요
        self.openrouter_api_key = openrouter_api_key

        # -------------------------------
        # 🔥 OpenRouter 기반 모델 생성
        # -------------------------------
        self.openai = OpenRouterChatModel(
            model=model_name,
            api_key=openrouter_api_key,
            temperature=temp
        )

        # -------------------------------
        # 🔥 MemoryMixin 기본 구조
        # -------------------------------
        self.memory = memory or DocumentArray()

        # -------------------------------
        # 🔥 ThinkGPT 체인들 초기화 (OpenRouter 모델 사용)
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

        # Ask the Qwen model
        result = self.openai.predict(prompt)

        from langchain.schema import LLMResult, Generation
        return LLMResult(generations=[[Generation(text=result)]])

    def predict(self, prompt: str, stop=None, remember=0):
        return self.generate([[prompt]], remember=remember).generations[0][0].text

