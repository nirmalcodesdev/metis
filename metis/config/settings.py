"""Metis application settings — pydantic-settings powered."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ReasoningEffort = Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"]
ApiType = Literal["responses", "chat_completions"]

DEFAULT_MAX_TURNS = 500


def _lowercase(value: object) -> object:
    """Enum-like env values are matched case-insensitively (``None`` is ``none``)."""
    return value.strip().lower() if isinstance(value, str) else value


_BASE_CONFIG = SettingsConfigDict(
    case_sensitive=False,
    populate_by_name=True,
    extra="ignore",
)


class LlmSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, alias="METIS_LLM")
    api_type: ApiType | None = Field(
        default=None,
        validation_alias=AliasChoices("METIS_API_TYPE", "METIS_FORCE_API"),
        description="Force 'responses' or 'chat_completions' API path",
    )
    api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("LLM_API_KEY", "OPENAI_API_KEY"),
        repr=False,
    )
    api_base: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "LLM_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
            "LITELLM_BASE_URL",
            "OLLAMA_API_BASE",
        ),
    )
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="LLM_EXTRA_BODY",
        repr=False,
    )
    reasoning_effort: ReasoningEffort = Field(default="high", alias="METIS_REASONING_EFFORT")
    force_required_tool_choice: bool = Field(
        default=False,
        alias="METIS_FORCE_REQUIRED_TOOL_CHOICE",
    )
    prompt_cache: bool = Field(
        default=True,
        alias="METIS_PROMPT_CACHE",
    )
    # Providers cache prompts in fixed-size token blocks, so a fully cached prompt
    # can read back up to a block short. 128 covers the largest common size
    # (OpenAI; DeepSeek and GLM use 64, vLLM defaults to 16).
    cache_block_tokens: int = Field(default=128, ge=1, alias="METIS_CACHE_BLOCK_TOKENS")
    openrouter_sticky_sessions: bool = Field(
        default=False,
        alias="METIS_OPENROUTER_STICKY_SESSIONS",
    )
    disable_streaming: bool = Field(
        default=False,
        alias="LLM_DISABLE_STREAMING",
    )
    timeout: int = Field(default=300, alias="LLM_TIMEOUT")
    preflight_timeout: int = Field(default=30, ge=1, alias="LLM_PREFLIGHT_TIMEOUT")
    stream_idle_timeout: int = Field(default=300, ge=0, alias="LLM_STREAM_IDLE_TIMEOUT")
    stream_first_event_timeout: int = Field(
        default=120, ge=0, alias="LLM_STREAM_FIRST_EVENT_TIMEOUT"
    )
    stream_total_timeout: int = Field(default=600, ge=0, alias="LLM_STREAM_TOTAL_TIMEOUT")
    max_tool_calls_per_turn: int = Field(
        default=32,
        ge=0,
        alias="LLM_MAX_TOOL_CALLS_PER_TURN",
    )

    @field_validator("api_type", "reasoning_effort", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


class DedupeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, alias="METIS_DEDUPE_MODEL")
    reasoning_effort: ReasoningEffort | None = Field(
        default=None,
        alias="METIS_DEDUPE_REASONING_EFFORT",
    )
    api_key: str | None = Field(default=None, alias="DEDUPE_LLM_API_KEY", repr=False)
    api_base: str | None = Field(default=None, alias="DEDUPE_LLM_API_BASE")
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_BODY",
        repr=False,
    )

    @field_validator("reasoning_effort", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


class ContextSettings(BaseSettings):
    """Context-window management: per-tool-output caps and history compaction."""

    model_config = _BASE_CONFIG

    auto_compact: bool = Field(default=True, alias="METIS_CONTEXT_AUTO_COMPACT")
    compact_buffer_tokens: int = Field(default=20_000, gt=0, alias="METIS_CONTEXT_BUFFER_TOKENS")
    keep_tokens: int = Field(default=8_000, gt=0, alias="METIS_CONTEXT_KEEP_TOKENS")
    fallback_context_tokens: int = Field(
        default=200_000, gt=0, alias="METIS_CONTEXT_FALLBACK_TOKENS"
    )
    summary_max_tokens: int = Field(default=4_096, gt=0, alias="METIS_CONTEXT_SUMMARY_TOKENS")
    tool_output_max_tokens: int = Field(default=8_000, gt=0, alias="METIS_TOOL_OUTPUT_MAX_TOKENS")
    tool_output_max_lines: int = Field(default=2_000, gt=0, alias="METIS_TOOL_OUTPUT_MAX_LINES")
    # Floor above the truncation-notice size so a preview always fits.
    tool_output_max_bytes: int = Field(
        default=50 * 1024, ge=1024, alias="METIS_TOOL_OUTPUT_MAX_BYTES"
    )


class RuntimeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    image: str = Field(
        default="ghcr.io/usestrix/strix-sandbox:metis-local",
        alias="METIS_IMAGE",
    )
    backend: str = Field(default="docker", alias="METIS_RUNTIME_BACKEND")
    # Max screenshot/image tool outputs kept live per agent context (0 = none).
    max_context_images: int = Field(default=3, ge=0, alias="METIS_MAX_CONTEXT_IMAGES")


class TelemetrySettings(BaseSettings):
    model_config = _BASE_CONFIG

    enabled: bool = Field(default=True, alias="METIS_TELEMETRY")
    run_record_timings: bool = Field(default=False, alias="METIS_RUN_RECORD_TIMINGS")


WebSearchProvider = Literal["auto", "perplexity", "exa", "duckduckgo"]
ExaSearchType = Literal["auto", "fast", "instant", "deep-lite", "deep", "deep-reasoning"]


class IntegrationSettings(BaseSettings):
    model_config = _BASE_CONFIG

    perplexity_api_key: str | None = Field(
        default=None,
        alias="PERPLEXITY_API_KEY",
        repr=False,
    )
    exa_api_key: str | None = Field(
        default=None,
        alias="EXA_API_KEY",
        repr=False,
    )
    web_search_provider: WebSearchProvider = Field(
        default="auto",
        alias="METIS_WEB_SEARCH_PROVIDER",
    )
    exa_search_type: ExaSearchType = Field(
        default="auto",
        alias="METIS_EXA_SEARCH_TYPE",
    )
    exa_num_results: int = Field(
        default=5,
        ge=1,
        le=100,
        alias="METIS_EXA_NUM_RESULTS",
    )
    postman_api_key: str | None = Field(
        default=None,
        alias="POSTMAN_API_KEY",
        repr=False,
    )


class ViewerSettings(BaseSettings):
    model_config = _BASE_CONFIG

    # Base URL of the Metis relay the local viewer proxies to for email
    # verification and encrypted report delivery. The browser never talks to
    # the relay directly; the local server is the only caller.
    app_url: str = Field(default="https://app.metis.ai", alias="METIS_APP_URL")


CallbackTransportType = Literal["auto", "local", "interactsh"]


class CallbackSettings(BaseSettings):
    model_config = _BASE_CONFIG

    transport: CallbackTransportType = Field(
        default="auto",
        validation_alias="METIS_CALLBACK_TRANSPORT",
    )
    interactsh_server: str = Field(
        default="oast.fun,oast.live,oast.pro,oast.site,oast.online,oast.me",
        validation_alias="METIS_CALLBACK_INTERACTSH_SERVER",
    )
    domain: str | None = Field(
        default=None,
        validation_alias="METIS_CALLBACK_DOMAIN",
    )
    interactsh_token: str | None = Field(
        default=None,
        validation_alias="METIS_CALLBACK_INTERACTSH_TOKEN",
        repr=False,
    )


class MailboxSettings(BaseSettings):
    model_config = _BASE_CONFIG

    # Default IMAP connection parameters
    imap_host: str = Field(default="imap.gmail.com", validation_alias="METIS_IMAP_HOST")
    imap_port: int = Field(default=993, validation_alias="METIS_IMAP_PORT")
    poll_timeout: int = Field(default=60, validation_alias="METIS_MAIL_POLL_TIMEOUT")

    # Account A (User A)
    user_a_email: str | None = Field(default=None, validation_alias="METIS_MAIL_USER_A_EMAIL")
    user_a_password: str | None = Field(
        default=None, validation_alias="METIS_MAIL_USER_A_PASSWORD", repr=False
    )
    user_a_host: str | None = Field(default=None, validation_alias="METIS_MAIL_USER_A_HOST")
    user_a_port: int | None = Field(default=None, validation_alias="METIS_MAIL_USER_A_PORT")

    # Account B (User B)
    user_b_email: str | None = Field(default=None, validation_alias="METIS_MAIL_USER_B_EMAIL")
    user_b_password: str | None = Field(
        default=None, validation_alias="METIS_MAIL_USER_B_PASSWORD", repr=False
    )
    user_b_host: str | None = Field(default=None, validation_alias="METIS_MAIL_USER_B_HOST")
    user_b_port: int | None = Field(default=None, validation_alias="METIS_MAIL_USER_B_PORT")

    # Account C (User C - dedicated testbed for ATO testing)
    user_c_email: str | None = Field(default=None, validation_alias="METIS_MAIL_USER_C_EMAIL")
    user_c_password: str | None = Field(
        default=None, validation_alias="METIS_MAIL_USER_C_PASSWORD", repr=False
    )
    user_c_host: str | None = Field(default=None, validation_alias="METIS_MAIL_USER_C_HOST")
    user_c_port: int | None = Field(default=None, validation_alias="METIS_MAIL_USER_C_PORT")

    # Generic fallback IMAP credentials (e.g. single mailbox with +alias)
    imap_user: str | None = Field(default=None, validation_alias="METIS_IMAP_USER")
    imap_password: str | None = Field(
        default=None, validation_alias="METIS_IMAP_PASSWORD", repr=False
    )


class ProxySettings(BaseSettings):
    model_config = _BASE_CONFIG

    enabled: bool = Field(default=False, validation_alias="METIS_PROXY_ENABLED")
    provider: str = Field(default="webshare", validation_alias="METIS_PROXY_PROVIDER")
    server: str = Field(
        default="http://p.webshare.io:80", validation_alias="METIS_PROXY_SERVER"
    )
    username: str | None = Field(
        default=None, validation_alias="METIS_PROXY_USERNAME"
    )
    password: str | None = Field(
        default=None, validation_alias="METIS_PROXY_PASSWORD", repr=False
    )
    api_key: str | None = Field(
        default=None, validation_alias="METIS_WEBSHARE_API_KEY", repr=False
    )
    residential: bool = Field(
        default=False, validation_alias="METIS_PROXY_RESIDENTIAL"
    )
    rotate_on_ip_block: bool = Field(
        default=True, validation_alias="METIS_PROXY_ROTATE_ON_IP_BLOCK"
    )


class Settings(BaseSettings):
    model_config = _BASE_CONFIG

    llm: LlmSettings = Field(default_factory=LlmSettings)
    dedupe: DedupeSettings = Field(default_factory=DedupeSettings)
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    context: ContextSettings = Field(default_factory=ContextSettings)
    telemetry: TelemetrySettings = Field(default_factory=TelemetrySettings)
    integrations: IntegrationSettings = Field(default_factory=IntegrationSettings)
    viewer: ViewerSettings = Field(default_factory=ViewerSettings)
    callback: CallbackSettings = Field(default_factory=CallbackSettings)
    mailbox: MailboxSettings = Field(default_factory=MailboxSettings)
    proxy: ProxySettings = Field(default_factory=ProxySettings)
