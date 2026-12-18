from openai import OpenAI

class GPT5LLM:
    def __init__(self, model="gpt-5", api_key=None, temperature=0.0, max_tokens=800):
        if api_key is None:
            raise ValueError("api_key must be provided to GPT5LLM")

        self.client = OpenAI(api_key=api_key)
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens

    def predict(self, prompt: str):
        res = self.client.responses.create(
            model=self.model,
            input=prompt,
            max_tokens=self.max_tokens,
            temperature=self.temperature,
        )
        return res.output_text
