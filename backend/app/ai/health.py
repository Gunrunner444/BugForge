"""AI provider health types and OpenAI-compatible HTTP probes.

API keys are never included in returned objects or log messages.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass
class AIHealthStatus:
    """Result of a provider health check."""

    provider: str
    model: str
    is_local: bool
    reachable: bool
    configured: bool
    model_available: bool | None  # None = unknown (couldn't verify)
    error: str | None = None
    capabilities: list[str] | None = None


_DEFAULT_CAPABILITIES = [
    "analysis",
    "test_generation",
    "patch_generation",
    "completion",
]


def default_capabilities() -> list[str]:
    return list(_DEFAULT_CAPABILITIES)


async def probe_openai_compatible(
    *,
    provider: str,
    model: str,
    base_url: str,
    api_key: str,
    is_local: bool,
    configured: bool,
) -> AIHealthStatus:
    """Cheap GET /models probe used by OpenAI and local OpenAI-compatible backends."""
    reachable = False
    model_available: bool | None = None
    error: str | None = None

    try:
        headers: dict[str, str] = {}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            models_url = base_url.rstrip("/").removesuffix("/chat/completions") + "/models"
            resp = await client.get(models_url, headers=headers)
            reachable = True
            if resp.status_code != 200:
                error = f"unexpected_status:{resp.status_code}"
            else:
                entries = resp.json()["data"]
                if not isinstance(entries, list):
                    raise ValueError("invalid model list")
                model_ids = {
                    item.get("id") or item.get("name") for item in entries if isinstance(item, dict)
                }
                model_ids = {mid for mid in model_ids if isinstance(mid, str) and mid.strip()}
                if model_ids:
                    model_available = model in model_ids or (
                        is_local and ":" not in model and f"{model}:latest" in model_ids
                    )
    except httpx.ConnectError:
        error = "connection_refused"
    except httpx.TimeoutException:
        error = "timeout"
    except (ValueError, KeyError, TypeError, httpx.HTTPError):
        error = "invalid_provider_response"

    return AIHealthStatus(
        provider=provider,
        model=model,
        is_local=is_local,
        reachable=reachable,
        configured=configured,
        model_available=model_available,
        error=error,
        capabilities=default_capabilities() if reachable and not error else None,
    )
