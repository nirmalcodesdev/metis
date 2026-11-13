"""LiteLLM model-name resolution for local cost estimates."""

from __future__ import annotations

from functools import lru_cache
from typing import Any, cast


# When a bare model name matches several LiteLLM providers at differing
# prices, prefer the vendor's own namespace (e.g. grok-4.5 -> xai/) so the
# estimate reflects the first-party listing instead of a reseller's. Unknown
# families resolve to no preference and the resolver returns None, exactly as
# before. Keys are the model family (the leading token of the bare name).
_VENDOR_PROVIDER_HINTS: dict[str, str] = {
    "grok": "xai",
    "gpt": "openai",
    "claude": "anthropic",
    "gemini": "google",
    "deepseek": "deepseek",
    "kimi": "moonshot",
    "minimax": "minimax",
    "glm": "zai",
    "qwen": "dashscope",
}


def _pick_suffix_match(model_cost: dict[str, dict[str, Any]], name: str) -> str | None:
    """Pick a provider-qualified entry whose key ends with ``/name``.

    Resolves immediately when the suffix is unique or every provider prices it
    identically. Same model at differing provider prices: fall back to the
    vendor's own namespace when the family is a known one (e.g. grok-4.5 ->
    xai/) so a bare name still resolves deterministically to a first-party
    listing instead of a reseller's; otherwise return None rather than guess.
    """
    matches = sorted(key for key in model_cost if key.endswith(f"/{name}"))
    if not matches:
        return None
    prices = {
        (
            model_cost[key].get("input_cost_per_token"),
            model_cost[key].get("output_cost_per_token"),
        )
        for key in matches
        if isinstance(model_cost.get(key), dict)
    }
    if len(matches) == 1 or len(prices) == 1:
        return matches[0]
    family = name.split("-", 1)[0].split("_", 1)[0].strip().lower()
    vendor = _VENDOR_PROVIDER_HINTS.get(family)
    if vendor:
        vendor_matches = [key for key in matches if key.split("/", 1)[0] == vendor]
        if len(vendor_matches) == 1:
            return vendor_matches[0]
    return None


@lru_cache(maxsize=512)
def resolve_litellm_model(model: str) -> str | None:
    """Return a provider-qualified model name that LiteLLM can price."""
    try:
        import litellm

        normalized = model.strip()
        for prefix in ("litellm/", "any-llm/", "openai/"):
            if normalized.startswith(prefix):
                normalized = normalized.removeprefix(prefix)
                break
        if not normalized:
            return None

        model_cost = cast(
            "dict[str, dict[str, Any]]",
            getattr(litellm, "model_cost"),  # noqa: B009
        )
        bare_entry = model_cost.get(normalized)
        if "/" not in normalized and isinstance(bare_entry, dict):
            provider = bare_entry.get("litellm_provider")
            if isinstance(provider, str) and provider:
                return f"{provider}/{normalized}"
        if "/" in normalized and isinstance(bare_entry, dict):
            return normalized

        names = [normalized]
        if "/" in normalized:
            names.append(normalized.rsplit("/", 1)[-1])
        for name in names:
            resolved = _pick_suffix_match(model_cost, name)
            if resolved is not None:
                return resolved
        return None  # noqa: TRY300
    except Exception:  # noqa: BLE001
        return None
