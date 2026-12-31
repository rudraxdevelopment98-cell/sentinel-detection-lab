"""The only module that talks to a model. Used by `python -m lab summarise <case> --ai` and nothing else."""

import json
import os

MODEL = "claude-opus-5-6"
# US dollars per million tokens, https://platform.claude.com/docs/en/about-claude/pricing
INPUT_PRICE, OUTPUT_PRICE = 4.00, 20.00
MAX_OUTPUT_TOKENS = 8000
MAX_COST = 0.25
TIMEOUT_SECONDS = 120


class AIError(Exception):
    pass


def cost(input_tokens, output_tokens):
    return (input_tokens * INPUT_PRICE + output_tokens * OUTPUT_PRICE) / 1_000_000


def ask(system, user, schema):
    """Return (parsed JSON, cost in dollars). Raises AIError if there is no usable answer."""
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise AIError("set ANTHROPIC_API_KEY to use --ai, or leave --ai out for the rule-based summary")
    try:
        import anthropic
    except ImportError as error:
        raise AIError("the AI extra is not installed: pip install -e '.[ai]'") from error

    # No retries: a retry after a timeout could be billed twice and pass the cost limit.
    try:
        client = anthropic.Anthropic(timeout=TIMEOUT_SECONDS, max_retries=0)
        messages = [{"role": "user", "content": user}]
        size = client.messages.count_tokens(model=MODEL, system=system, messages=messages).input_tokens
        worst_case = cost(size, MAX_OUTPUT_TOKENS)
        if worst_case > MAX_COST:
            raise AIError(f"this case could cost ${worst_case:.2f}, the limit is ${MAX_COST:.2f}")
        response = client.messages.create(
            model=MODEL,
            max_tokens=MAX_OUTPUT_TOKENS,
            system=system,
            messages=messages,
            output_config={"effort": "medium", "format": {"type": "json_schema", "schema": schema}},
        )
    except anthropic.AnthropicError as error:
        raise AIError(f"the API call failed: {error}") from error

    # Security logs can trigger a refusal. The rule-based summary still exists, so stopping is fine.
    if response.stop_reason != "end_turn":
        raise AIError(f"no usable answer, stop reason: {response.stop_reason}")
    text = next(block.text for block in reversed(response.content) if block.type == "text")
    return json.loads(text), cost(response.usage.input_tokens, response.usage.output_tokens)
