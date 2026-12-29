import openai

from config import LLM_PARAMS, settings


def summarize(topic: str) -> str:
    # Cap inherited through configuration (spread kwargs): no explicit cap is
    # visible at the call site — the bounded observation is retained; the rule
    # no longer asserts unlimited output or unconstrained spend.
    client = openai.OpenAI(api_key=settings.LLM_API_KEY)
    response = client.chat.completions.create(
        model=settings.LLM_MODEL,
        messages=[{"role": "user", "content": topic}],
        **LLM_PARAMS,
    )
    return response.choices[0].message.content
