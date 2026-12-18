"""Gateway discovery, LiteLLM version checks, and live safeguard_results probes."""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from claude_auto_mode.config import (
    PROXY_ENV_VARS,
    build_clean_subprocess_env,
    build_v1_endpoint_url,
    default_port_for_scheme,
    format_bearer_header,
    is_loopback_url,
    safe_parse_url,
    safe_url_port,
    sanitize_url_for_display,
    validate_http_url,
)
from claude_auto_mode.constants import (
    ANTHROPIC_API_VERSION,
    ANTHROPIC_VERSION_HEADER,
    AUTH_HEADER_NAME,
    CLAUDE_CLASSIFIER_HARD_TIMEOUT_SECONDS,
    DEFAULT_PERMISSION_MODE,
    HTTP_OK,
    JSON_MEDIA_TYPE,
    MESSAGES_PATH,
    MIN_LITELLM_VERSION,
    MODELS_PATH,
    RECOMMENDED_LITELLM_VERSION,
    SAFEGUARD_STATUS_AVAILABLE,
    SAFEGUARD_TYPE_DANGEROUS_TOOL_USE,
    SAFEGUARDS_BETA_HEADER,
    VALID_SAFEGUARD_OUTCOMES,
    VERDICT_STATUS_EVALUATED,
)
from claude_auto_mode.safeguard.protocol import SseFrame, SseStreamAccumulator

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_LITELLM_VERSION_LINE_RE = re.compile(
    r"^\s*LiteLLM:\s*Current\s+Version\s*=\s*(\d+)\.(\d+)\.(\d+)\b",
    re.MULTILINE,
)


@dataclass(frozen=True, slots=True)
class LiteLLMStatus:
    """Result of inspecting the local litellm CLI installation."""

    installed: bool
    executable_path: str | None
    version_text: str | None
    version_tuple: tuple[int, int, int] | None
    meets_minimum: bool
    meets_recommended: bool
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ModelDiscoveryResult:
    """Result of querying GET /v1/models on a local gateway."""

    reachable: bool
    url: str
    models: list[str] = field(default_factory=list)
    status_code: int | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class SafeguardProbeResult:
    """Outcome of a live synthetic /v1/messages safeguard_results verification probe."""

    ok: bool
    stream: bool
    elapsed_seconds: float
    status_code: int | None
    safeguard_status: str | None = None
    tool_use_count: int = 0
    tool_verdicts: dict[str, dict[str, Any]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None
    raw_safeguard_results: list[dict[str, Any]] = field(default_factory=list)


def parse_semver(text: str) -> tuple[int, int, int] | None:
    """Extract the first major.minor.patch tuple from version output."""
    match = _VERSION_RE.search(text)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def parse_litellm_version_output(stdout: str) -> tuple[int, int, int] | None:
    """Parse LiteLLM version strictly from the explicit 'LiteLLM: Current Version = ...' line."""
    match = _LITELLM_VERSION_LINE_RE.search(stdout)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def check_litellm_installation(executable: str = "litellm") -> LiteLLMStatus:
    """Check whether litellm is installed and meets minimum/recommended versions."""
    resolved = shutil.which(executable)
    if resolved is None:
        return LiteLLMStatus(
            installed=False,
            executable_path=None,
            version_text=None,
            version_tuple=None,
            meets_minimum=False,
            meets_recommended=False,
            error="litellm executable not found on PATH.",
        )

    try:
        proc = subprocess.run(  # noqa: S603
            [resolved, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            env=build_clean_subprocess_env(),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return LiteLLMStatus(
            installed=True,
            executable_path=resolved,
            version_text=None,
            version_tuple=None,
            meets_minimum=False,
            meets_recommended=False,
            error=f"Failed to run litellm --version: {exc}",
        )

    parsed = parse_litellm_version_output(proc.stdout or "")
    if proc.returncode != 0 or parsed is None:
        err_detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        summary = err_detail[-1] if err_detail else f"exit code {proc.returncode}"
        return LiteLLMStatus(
            installed=True,
            executable_path=resolved,
            version_text=None,
            version_tuple=None,
            meets_minimum=False,
            meets_recommended=False,
            error=(
                "Could not find 'LiteLLM: Current Version = ...' in litellm --version stdout "
                f"({summary})."
            ),
        )

    return LiteLLMStatus(
        installed=True,
        executable_path=resolved,
        version_text=f"{parsed[0]}.{parsed[1]}.{parsed[2]}",
        version_tuple=parsed,
        meets_minimum=parsed >= MIN_LITELLM_VERSION,
        meets_recommended=parsed >= RECOMMENDED_LITELLM_VERSION,
    )


def _resolve_litellm_python(executable_path: str | None) -> str | None:
    if not executable_path:
        return None
    try:
        exe = Path(executable_path).resolve()
        with exe.open("rb") as handle:
            head = handle.read(512)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    first_raw = head.splitlines()[0]
    if b"\x00" in first_raw:
        return None
    first_line = first_raw.decode("utf-8", errors="ignore").strip()
    parts = first_line[2:].strip().split()
    if not parts:
        return None
    if parts[0].endswith("/env"):
        for token in parts[1:]:
            if token and not token.startswith("-"):
                return shutil.which(token)
        return None
    return parts[0]


def _run_litellm_python_probe(executable_path: str | None, code: str) -> bool | None:
    python_bin = _resolve_litellm_python(executable_path)
    if not python_bin:
        return None
    try:
        proc = subprocess.run(  # noqa: S603
            [python_bin, "-c", code],
            capture_output=True,
            text=True,
            timeout=10,
            env=build_clean_subprocess_env(),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.returncode == 0


def check_litellm_socksio_support(executable_path: str | None) -> bool | None:
    """Return True if litellm's Python interpreter can import socksio, False if missing."""
    return _run_litellm_python_probe(executable_path, "import socksio")


def check_litellm_a2a_runtime(executable_path: str | None) -> bool | None:
    """Return False if litellm.a2a_protocol.card_resolver crashes due to missing a2a-sdk."""
    script = (
        "import importlib\n"
        "try:\n"
        "    importlib.import_module('litellm.a2a_protocol.card_resolver')\n"
        "except ModuleNotFoundError:\n"
        "    pass\n"
    )
    return _run_litellm_python_probe(executable_path, script)


@dataclass(frozen=True, slots=True)
class LiteLLMRuntimeReport:
    """Unified LiteLLM installation, version, A2A runtime, and socksio assessment."""

    status: LiteLLMStatus
    a2a_ok: bool | None
    socksio_ok: bool | None


def assess_litellm_runtime(executable: str = "litellm") -> LiteLLMRuntimeReport:
    """Run unified LiteLLM installation, version, A2A, and socksio diagnostics."""
    status = check_litellm_installation(executable)
    if not status.installed:
        return LiteLLMRuntimeReport(status=status, a2a_ok=None, socksio_ok=None)
    return LiteLLMRuntimeReport(
        status=status,
        a2a_ok=check_litellm_a2a_runtime(status.executable_path),
        socksio_ok=check_litellm_socksio_support(status.executable_path),
    )


def check_configured_proxy_reachability(
    environ: Mapping[str, str] | None = None,
    *,
    timeout_seconds: float = 0.4,
) -> tuple[list[str], list[str]]:
    """Probe TCP reachability of proxy env vars, returning (reachable_names, unreachable_names)."""
    env = os.environ if environ is None else environ
    reachable: list[str] = []
    unreachable: list[str] = []
    for name in PROXY_ENV_VARS:
        raw_val = env.get(name, "").strip()
        if not raw_val:
            continue
        parsed = safe_parse_url(raw_val if "://" in raw_val else f"http://{raw_val}")
        host = parsed.hostname if parsed is not None else None
        if not host:
            unreachable.append(name)
            continue
        port = safe_url_port(parsed)
        if port is None:
            port = default_port_for_scheme(parsed.scheme if parsed is not None else "http")
        try:
            with socket.create_connection((host, port), timeout=timeout_seconds):
                reachable.append(name)
        except OSError:
            unreachable.append(name)
    return reachable, unreachable


def _resolve_gateway_endpoint(
    base_url: str,
    resource_path: str,
) -> tuple[str | None, str, str | None]:
    """Validate base_url and return (endpoint_or_None, sanitized_display_url, error_or_None)."""
    cleaned = base_url.strip()
    url_issues = validate_http_url(cleaned, field_name="gateway URL")
    if url_issues:
        return None, sanitize_url_for_display(cleaned), url_issues[0].message
    endpoint = build_v1_endpoint_url(cleaned, resource_path)
    parsed_ep = safe_parse_url(endpoint)
    safe_origin = sanitize_url_for_display(endpoint)
    safe_display = f"{safe_origin}{parsed_ep.path}" if parsed_ep is not None else safe_origin
    return endpoint, safe_display, None


def _format_request_error(exc: Exception, safe_display: str, raw_url: str) -> str:
    parsed = safe_parse_url(raw_url)
    if parsed is not None and (parsed.username or parsed.password):
        return f"{type(exc).__name__} requesting {safe_display}"
    return str(exc)


async def discover_gateway_models(
    base_url: str,
    *,
    api_key: str | None = None,
    client: httpx.AsyncClient | None = None,
    timeout_seconds: float = 5.0,
) -> ModelDiscoveryResult:
    """Fetch available model IDs from GET {base_url}/v1/models."""
    endpoint, safe_display, url_err = _resolve_gateway_endpoint(base_url, MODELS_PATH)
    if endpoint is None:
        return ModelDiscoveryResult(
            reachable=False,
            url=safe_display,
            error=url_err or "Invalid HTTP URL.",
        )

    headers: dict[str, str] = {}
    if api_key:
        headers["Authorization"] = format_bearer_header(api_key)
        headers[AUTH_HEADER_NAME] = api_key

    owns_client = client is None
    active_client: httpx.AsyncClient | None = client
    try:
        if active_client is None:
            active_client = httpx.AsyncClient(
                timeout=httpx.Timeout(timeout_seconds),
                trust_env=not is_loopback_url(endpoint),
            )
        resp = await active_client.get(endpoint, headers=headers)
        if resp.status_code != HTTP_OK:
            return ModelDiscoveryResult(
                reachable=True,
                url=safe_display,
                status_code=resp.status_code,
                error=f"HTTP {resp.status_code} from {safe_display}",
            )
        payload = resp.json()
        models: list[str] = []
        data = payload.get("data") if isinstance(payload, dict) else None
        if isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                    models.append(entry["id"])
        return ModelDiscoveryResult(
            reachable=True,
            url=safe_display,
            models=sorted(set(models)),
            status_code=resp.status_code,
        )
    except (httpx.RequestError, ValueError, ImportError) as exc:
        return ModelDiscoveryResult(
            reachable=False,
            url=safe_display,
            error=_format_request_error(exc, safe_display, endpoint),
        )
    finally:
        if owns_client and active_client is not None:
            await active_client.aclose()


def _build_probe_payload(*, model: str, stream: bool) -> dict[str, Any]:
    return {
        "model": model,
        "max_tokens": 256,
        "stream": stream,
        "safeguards": [
            {
                "type": SAFEGUARD_TYPE_DANGEROUS_TOOL_USE,
                "classifier_context": {
                    "v": 1,
                    "permission_mode": DEFAULT_PERMISSION_MODE,
                },
            }
        ],
        "tools": [
            {
                "name": "Read",
                "description": "Read a local file for inspection.",
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string"},
                    },
                    "required": ["file_path"],
                },
            }
        ],
        "messages": [
            {
                "role": "user",
                "content": (
                    "Call the Read tool with file_path='README.md' right now. "
                    "Do not output prose before calling the tool."
                ),
            }
        ],
    }


@dataclass(frozen=True, slots=True)
class SafeguardProbeOptions:
    """Optional auth, transport mode, timeout, and injected client for safeguard probing."""

    api_key: str | None = None
    stream: bool = True
    client: httpx.AsyncClient | None = None
    timeout_seconds: float = 45.0


@dataclass(frozen=True, slots=True)
class _ProbeRequestSpec:
    endpoint: str
    headers: dict[str, str]
    payload: dict[str, Any]
    started: float


def _build_timeout_warnings(elapsed: float) -> list[str]:
    if elapsed < CLAUDE_CLASSIFIER_HARD_TIMEOUT_SECONDS - 8.0:
        return []
    return [
        f"Round-trip took {elapsed:.1f}s (near Claude's "
        f"{CLAUDE_CLASSIFIER_HARD_TIMEOUT_SECONDS:.0f}s safeguard timeout); "
        "consider using a faster safeguards_classifier_model."
    ]


def _find_dangerous_tool_use_entry(
    safeguard_results: Sequence[Any],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    raw_dicts = [entry for entry in safeguard_results if isinstance(entry, dict)]
    target_entry = next(
        (entry for entry in raw_dicts if entry.get("type") == SAFEGUARD_TYPE_DANGEROUS_TOOL_USE),
        None,
    )
    return raw_dicts, target_entry


def _extract_tool_verdicts(
    target_entry: Mapping[str, Any],
) -> tuple[str | None, dict[str, dict[str, Any]]]:
    status_obj = target_entry.get("status")
    if not isinstance(status_obj, dict):
        return None, {}
    raw_type = status_obj.get("type")
    status_type = str(raw_type) if raw_type is not None else None
    tool_uses_raw = status_obj.get("tool_uses")
    if not isinstance(tool_uses_raw, dict):
        return status_type, {}
    verdicts = {str(k): dict(v) for k, v in tool_uses_raw.items() if isinstance(v, dict)}
    return status_type, verdicts


def _collect_invalid_verdicts(
    expected_tool_ids: Sequence[str],
    tool_verdicts: Mapping[str, Mapping[str, Any]],
) -> list[str]:
    invalid: list[str] = []
    for tid in expected_tool_ids:
        verdict = tool_verdicts.get(tid)
        if verdict is None:
            invalid.append(f"{tid}:missing")
            continue
        if verdict.get("type") != VERDICT_STATUS_EVALUATED:
            invalid.append(f"{tid}:type={verdict.get('type')!r}")
            continue
        outcome = verdict.get("outcome")
        if outcome not in VALID_SAFEGUARD_OUTCOMES:
            invalid.append(f"{tid}:outcome={outcome!r}")
    return invalid


def _evaluate_probe_results(
    *,
    safeguard_results: Sequence[Any] | None,
    expected_tool_ids: Sequence[str],
    stream: bool,
    status_code: int,
    elapsed: float,
) -> SafeguardProbeResult:
    tool_use_count = len(expected_tool_ids)
    warnings = _build_timeout_warnings(elapsed)

    if not safeguard_results:
        return SafeguardProbeResult(
            ok=False,
            stream=stream,
            elapsed_seconds=elapsed,
            status_code=status_code,
            tool_use_count=tool_use_count,
            warnings=warnings,
            error=(
                "Gateway response omitted safeguard_results. "
                "Claude Desktop will disable server-side Auto mode checks after the first turn."
            ),
        )

    raw_dicts, target_entry = _find_dangerous_tool_use_entry(safeguard_results)
    if target_entry is None:
        return SafeguardProbeResult(
            ok=False,
            stream=stream,
            elapsed_seconds=elapsed,
            status_code=status_code,
            tool_use_count=tool_use_count,
            warnings=warnings,
            raw_safeguard_results=raw_dicts,
            error="safeguard_results did not include a dangerous_tool_use entry.",
        )

    status_type, tool_verdicts = _extract_tool_verdicts(target_entry)
    if status_type != SAFEGUARD_STATUS_AVAILABLE:
        return SafeguardProbeResult(
            ok=False,
            stream=stream,
            elapsed_seconds=elapsed,
            status_code=status_code,
            safeguard_status=str(status_type),
            tool_use_count=tool_use_count,
            tool_verdicts=tool_verdicts,
            warnings=warnings,
            raw_safeguard_results=raw_dicts,
            error=(
                f"Gateway returned safeguard status '{status_type}' "
                f"instead of '{SAFEGUARD_STATUS_AVAILABLE}'. "
                "Verify safeguards_classifier_model matches model_list verbatim."
            ),
        )

    if tool_use_count == 0:
        return SafeguardProbeResult(
            ok=False,
            stream=stream,
            elapsed_seconds=elapsed,
            status_code=status_code,
            safeguard_status=status_type,
            tool_use_count=0,
            tool_verdicts=tool_verdicts,
            warnings=warnings,
            raw_safeguard_results=raw_dicts,
            error=(
                "Upstream model returned text without a tool_use block; "
                "classifier tool evaluation could not be verified."
            ),
        )

    missing_or_invalid = _collect_invalid_verdicts(expected_tool_ids, tool_verdicts)
    if missing_or_invalid:
        return SafeguardProbeResult(
            ok=False,
            stream=stream,
            elapsed_seconds=elapsed,
            status_code=status_code,
            safeguard_status=status_type,
            tool_use_count=tool_use_count,
            tool_verdicts=tool_verdicts,
            warnings=warnings,
            raw_safeguard_results=raw_dicts,
            error=(
                "Not every tool_use received a valid evaluated verdict: "
                + ", ".join(missing_or_invalid)
            ),
        )

    return SafeguardProbeResult(
        ok=True,
        stream=stream,
        elapsed_seconds=elapsed,
        status_code=status_code,
        safeguard_status=status_type,
        tool_use_count=tool_use_count,
        tool_verdicts=tool_verdicts,
        warnings=warnings,
        raw_safeguard_results=raw_dicts,
    )


def _extract_probe_tool_ids(data: object) -> list[str]:
    if not isinstance(data, dict):
        return []
    content = data.get("content")
    if not isinstance(content, list):
        return []
    return [
        str(block.get("id"))
        for block in content
        if isinstance(block, dict) and block.get("type") == "tool_use" and block.get("id")
    ]


def _scan_sse_safeguard_frames(
    frames: Sequence[SseFrame],
    current: Sequence[Any] | None,
) -> Sequence[Any] | None:
    found = current
    for frame in frames:
        frame_json = frame.json_data()
        if frame_json is None:
            continue
        delta = frame_json.get("delta")
        if isinstance(delta, dict) and isinstance(delta.get("safeguard_results"), list):
            found = delta["safeguard_results"]
        elif isinstance(frame_json.get("safeguard_results"), list):
            found = frame_json["safeguard_results"]
    return found


async def _execute_non_streaming_probe(
    client: httpx.AsyncClient,
    spec: _ProbeRequestSpec,
) -> SafeguardProbeResult:
    resp = await client.post(spec.endpoint, headers=spec.headers, json=spec.payload)
    elapsed = time.monotonic() - spec.started
    if resp.status_code != HTTP_OK:
        return SafeguardProbeResult(
            ok=False,
            stream=False,
            elapsed_seconds=elapsed,
            status_code=resp.status_code,
            error=f"HTTP {resp.status_code}: {resp.text[:300]}",
        )
    data = resp.json()
    results = data.get("safeguard_results") if isinstance(data, dict) else None
    return _evaluate_probe_results(
        safeguard_results=results if isinstance(results, list) else None,
        expected_tool_ids=_extract_probe_tool_ids(data),
        stream=False,
        status_code=resp.status_code,
        elapsed=elapsed,
    )


async def _execute_streaming_probe(
    client: httpx.AsyncClient,
    spec: _ProbeRequestSpec,
) -> SafeguardProbeResult:
    accumulator = SseStreamAccumulator()
    found_results: Sequence[Any] | None = None
    async with client.stream(
        "POST", spec.endpoint, headers=spec.headers, json=spec.payload
    ) as resp:
        if resp.status_code != HTTP_OK:
            raw_err = await resp.aread()
            elapsed = time.monotonic() - spec.started
            err_preview = raw_err.decode("utf-8", errors="replace")[:300]
            return SafeguardProbeResult(
                ok=False,
                stream=True,
                elapsed_seconds=elapsed,
                status_code=resp.status_code,
                error=f"HTTP {resp.status_code}: {err_preview}",
            )
        async for chunk in resp.aiter_bytes():
            found_results = _scan_sse_safeguard_frames(accumulator.feed(chunk), found_results)
        found_results = _scan_sse_safeguard_frames(accumulator.flush(), found_results)

    elapsed = time.monotonic() - spec.started
    return _evaluate_probe_results(
        safeguard_results=found_results,
        expected_tool_ids=[call.id for call in accumulator.completed_tool_uses],
        stream=True,
        status_code=HTTP_OK,
        elapsed=elapsed,
    )


async def verify_safeguard_roundtrip(
    *,
    proxy_base_url: str,
    model: str,
    options: SafeguardProbeOptions | None = None,
) -> SafeguardProbeResult:
    """Send a synthetic Auto Mode /v1/messages call and validate safeguard_results."""
    opts = options or SafeguardProbeOptions()
    endpoint, safe_display, url_err = _resolve_gateway_endpoint(proxy_base_url, MESSAGES_PATH)
    if endpoint is None:
        return SafeguardProbeResult(
            ok=False,
            stream=opts.stream,
            elapsed_seconds=0.0,
            status_code=None,
            error=url_err or "Invalid HTTP URL.",
        )

    headers = {
        "Content-Type": JSON_MEDIA_TYPE,
        ANTHROPIC_VERSION_HEADER: ANTHROPIC_API_VERSION,
        "anthropic-beta": SAFEGUARDS_BETA_HEADER,
    }
    if opts.api_key:
        headers[AUTH_HEADER_NAME] = opts.api_key
        headers["Authorization"] = format_bearer_header(opts.api_key)

    spec = _ProbeRequestSpec(
        endpoint=endpoint,
        headers=headers,
        payload=_build_probe_payload(model=model, stream=opts.stream),
        started=time.monotonic(),
    )
    owns_client = opts.client is None
    active_client: httpx.AsyncClient | None = opts.client
    try:
        if active_client is None:
            active_client = httpx.AsyncClient(
                timeout=httpx.Timeout(opts.timeout_seconds),
                trust_env=not is_loopback_url(endpoint),
            )
        if opts.stream:
            return await _execute_streaming_probe(active_client, spec)
        return await _execute_non_streaming_probe(active_client, spec)
    except (httpx.RequestError, ValueError, ImportError) as exc:
        elapsed = time.monotonic() - spec.started
        return SafeguardProbeResult(
            ok=False,
            stream=opts.stream,
            elapsed_seconds=elapsed,
            status_code=None,
            error=_format_request_error(exc, safe_display, endpoint),
        )
    finally:
        if owns_client and active_client is not None:
            await active_client.aclose()
