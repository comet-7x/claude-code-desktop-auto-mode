"""CLI entrypoint for claude-code-desktop-auto-mode (claude-auto-mode / cam)."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, TypeVar

import typer
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from typer.core import TyperCommand

from claude_auto_mode import __version__
from claude_auto_mode.claude_inspector import (
    assess_desktop_gateway_url,
    fix_claude_code_settings,
    inspect_claude_code_settings,
    inspect_claude_desktop_3p,
)
from claude_auto_mode.config import (
    EngineType,
    LiteLLMConfigSpec,
    SidecarConfig,
    ValidationIssue,
    build_clean_subprocess_env,
    build_litellm_config,
    default_config_path,
    detect_config_engine,
    detect_proxy_env_vars,
    engine_config_targets_loopback_only,
    ensure_v1_base_url,
    generate_master_key,
    has_socks_proxy_env,
    load_yaml_file,
    mask_secret,
    sanitize_url_for_display,
    strip_provider_prefix,
    strip_v1_suffix,
    validate_engine_config,
    validate_http_url,
    validate_litellm_config,
    validate_sidecar_config,
    write_yaml_file,
)
from claude_auto_mode.constants import (
    BUILTIN_CLASSIFIER_DEPRECATION_DATE,
    DEFAULT_HOST,
    DEFAULT_LITELLM_CONFIG_PATH,
    DEFAULT_MAGPIE_BASE_URL,
    DEFAULT_PROXY_PORT,
    DEFAULT_PROXY_URL,
    DEFAULT_SIDECAR_CONFIG_PATH,
    HTTP_OK,
    KEY_PREFIX_LITELLM,
    KEY_PREFIX_SIDECAR,
    MIN_LITELLM_VERSION_STR,
    RECOMMENDED_LITELLM_VERSION_STR,
    SECURE_FILE_MODE,
)
from claude_auto_mode.probe import (
    LiteLLMRuntimeReport,
    ModelDiscoveryResult,
    SafeguardProbeOptions,
    SafeguardProbeResult,
    assess_litellm_runtime,
    check_configured_proxy_reachability,
    discover_gateway_models,
    verify_safeguard_roundtrip,
)
from claude_auto_mode.safeguard.server import run_sidecar_server
from claude_auto_mode.service import (
    LaunchAgentOptions,
    get_launch_agent_status,
    install_launch_agent,
    prepare_launch_agent_spec,
    read_recent_logs,
    uninstall_launch_agent,
)

_MAX_DISCOVERED_PREVIEW = 8

app = typer.Typer(
    name="claude-auto-mode",
    help=(
        "Dual-mode safeguard gateway toolkit (LiteLLM + Magpie orchestrator and built-in "
        "Python sidecar) for Claude Desktop & Claude Code Auto Mode."
    ),
    no_args_is_help=True,
)
service_app = typer.Typer(
    name="service",
    help="Manage the macOS LaunchAgent background service.",
    no_args_is_help=True,
)
app.add_typer(service_app, name="service")

console = Console()
err_console = Console(stderr=True)


def _version_callback(value: object) -> None:
    if value:
        console.print(f"claude-auto-mode {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    *,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show package version and exit.",
        ),
    ] = False,
) -> None:
    """Claude Desktop / Code Auto Mode Safeguard Gateway Toolkit."""


_OptionsT = TypeVar("_OptionsT")


def _register_options_command(
    target_app: typer.Typer,
    *,
    command_name: str,
    options_cls: type[_OptionsT],
    handler: Callable[[_OptionsT], None],
) -> None:
    helper = typer.Typer(add_completion=False, pretty_exceptions_short=True)
    helper.command()(options_cls)
    built = typer.main.get_command(helper)
    factory = built.callback
    if factory is None:
        raise RuntimeError(f"Failed to compile CLI options for {options_cls.__name__}")
    help_text = (handler.__doc__ or "").strip() or None

    def _invoke_with_options(**kwargs: object) -> None:
        opts = factory(**kwargs)
        handler(opts)

    class _BoundCommand(TyperCommand):
        def __init__(self, name: str | None = None, **_ignored: object) -> None:
            super().__init__(
                name=name or command_name,
                params=built.params,
                callback=_invoke_with_options,
                help=help_text,
                rich_markup_mode=target_app.rich_markup_mode,
            )

    @target_app.command(command_name, cls=_BoundCommand)
    def _placeholder() -> None:
        pass


def _detect_default_engine(explicit: EngineType | None) -> EngineType:
    if explicit is not None:
        return explicit
    if DEFAULT_LITELLM_CONFIG_PATH.expanduser().exists():
        return "litellm"
    if DEFAULT_SIDECAR_CONFIG_PATH.expanduser().exists():
        return "sidecar"
    return "litellm"


def _resolve_engine_and_config(
    explicit_engine: EngineType | None,
    config_path: Path | None,
    *,
    allow_parse_error: bool = False,
) -> tuple[EngineType, Path]:
    """Resolve engine and config path, inferring engine from --config YAML when present."""
    if config_path is None:
        chosen = _detect_default_engine(explicit_engine)
        return chosen, default_config_path(chosen)

    expanded = config_path.expanduser()
    if not expanded.exists():
        return _detect_default_engine(explicit_engine), expanded

    try:
        raw = load_yaml_file(expanded)
    except Exception as exc:
        if explicit_engine is not None or allow_parse_error:
            return _detect_default_engine(explicit_engine), expanded
        err_console.print(f"[red]Failed to parse {expanded}:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    inferred = detect_config_engine(raw)
    if inferred is not None:
        if explicit_engine is not None and explicit_engine != inferred:
            err_console.print(
                f"[red]Engine mismatch:[/red] {expanded} uses {inferred} format, "
                f"but --engine {explicit_engine} was requested."
            )
            raise typer.Exit(code=1)
        return inferred, expanded

    return _detect_default_engine(explicit_engine), expanded


def _load_and_validate(
    engine: EngineType,
    path: Path,
    *,
    host_override: str | None = None,
    port_override: int | None = None,
) -> tuple[dict[str, object], list[ValidationIssue]]:
    raw = load_yaml_file(path)
    return raw, validate_engine_config(
        engine,
        raw,
        host_override=host_override,
        port_override=port_override,
    )


def _extract_proxy_defaults_from_raw(
    engine: EngineType,
    raw: dict[str, object],
    *,
    config_label: Path,
    strict: bool = False,
) -> tuple[str | None, str | None]:
    if engine == "litellm":
        general = raw.get("general_settings")
        if strict and not isinstance(general, dict):
            raise ValueError(f"{config_label} is missing a general_settings mapping.")
        master_key = (
            str(general.get("master_key"))
            if isinstance(general, dict) and isinstance(general.get("master_key"), str)
            else None
        )
        model_list = raw.get("model_list")
        if strict and (not isinstance(model_list, list) or not model_list):
            raise ValueError(f"{config_label} is missing a non-empty model_list.")
        first_model: str | None = None
        if isinstance(model_list, list) and model_list:
            first = model_list[0]
            if isinstance(first, dict) and isinstance(first.get("model_name"), str):
                first_model = first["model_name"]
        return master_key, first_model

    try:
        cfg = SidecarConfig.from_dict(raw)
    except Exception:
        if strict:
            raise
        return None, None
    first_alias = next(iter(cfg.model_aliases), None)
    return cfg.master_key or None, first_alias or (cfg.classifier_model or None)


def _extract_proxy_defaults(
    engine: EngineType,
    config_path: Path,
    *,
    strict: bool = False,
) -> tuple[str | None, str | None]:
    """Read (master_key, default_model) from an existing config file if available."""
    if not config_path.exists():
        return None, None
    try:
        raw = load_yaml_file(config_path)
    except Exception:
        if strict:
            raise
        return None, None
    return _extract_proxy_defaults_from_raw(engine, raw, config_label=config_path, strict=strict)


@dataclass(frozen=True, slots=True)
class _InitOptions:
    engine: EngineType
    base_no_v1: str
    magpie_key: str | None
    upstream_model: str | None
    classifier_model: str | None
    coding_name: str
    master_key: str | None
    yes: bool


@dataclass(frozen=True, slots=True)
class _ResolvedInitInputs:
    upstream_model: str
    classifier_model: str
    coding_name: str
    magpie_key: str
    master_key: str


def _discover_magpie_models(base_no_v1: str, magpie_key: str | None, *, yes: bool) -> list[str]:
    safe_base = sanitize_url_for_display(base_no_v1)
    discovery = asyncio.run(discover_gateway_models(base_no_v1, api_key=magpie_key))
    if discovery.reachable and discovery.models:
        discovered = discovery.models
        preview = ", ".join(discovered[:_MAX_DISCOVERED_PREVIEW])
        suffix = " ..." if len(discovered) > _MAX_DISCOVERED_PREVIEW else ""
        console.print(
            f"[green]Discovered {len(discovered)} model(s) from Magpie ({safe_base}):[/green] "
            f"{preview}{suffix}"
        )
        return discovered
    if not yes:
        console.print(
            f"[yellow]Could not query models from {safe_base} "
            f"({discovery.error or 'unreachable'}). Proceeding with manual input.[/yellow]"
        )
    return []


def _resolve_init_inputs(opts: _InitOptions, discovered: list[str]) -> _ResolvedInitInputs:
    default_upstream = opts.upstream_model or (discovered[0] if discovered else "gpt-5")
    if opts.yes:
        resolved_upstream = default_upstream
        resolved_classifier = opts.classifier_model or resolved_upstream
        resolved_coding = opts.coding_name
        resolved_key = opts.magpie_key or os.environ.get("MAGPIE_API_KEY", "magpie-local-key")
    else:
        resolved_upstream = str(
            typer.prompt("Magpie upstream coding model ID", default=default_upstream)
        )
        resolved_classifier = str(
            typer.prompt(
                "Magpie safeguard classifier model ID (fast model recommended)",
                default=opts.classifier_model or resolved_upstream,
            )
        )
        resolved_coding = (
            str(typer.prompt("Exposed LiteLLM model_name", default=opts.coding_name))
            if opts.engine == "litellm"
            else opts.coding_name
        )
        resolved_key = (
            str(typer.prompt("Magpie API key", default="magpie-local-key", hide_input=True))
            if opts.magpie_key is None
            else opts.magpie_key
        )

    prefix = KEY_PREFIX_LITELLM if opts.engine == "litellm" else KEY_PREFIX_SIDECAR
    resolved_master_key = opts.master_key or generate_master_key(prefix)
    return _ResolvedInitInputs(
        upstream_model=resolved_upstream,
        classifier_model=resolved_classifier,
        coding_name=resolved_coding,
        magpie_key=resolved_key,
        master_key=resolved_master_key,
    )


def _build_init_payload(
    engine: EngineType, base_no_v1: str, inputs: _ResolvedInitInputs
) -> tuple[dict[str, object], list[ValidationIssue]]:
    openai_base = ensure_v1_base_url(base_no_v1)
    if engine == "litellm":
        same_model = strip_provider_prefix(inputs.classifier_model) == strip_provider_prefix(
            inputs.upstream_model
        )
        payload = build_litellm_config(
            LiteLLMConfigSpec(
                coding_model_name=inputs.coding_name,
                upstream_coding_model_id=inputs.upstream_model,
                magpie_openai_base_url=openai_base,
                magpie_api_key=inputs.magpie_key,
                master_key=inputs.master_key,
                classifier_model_name=inputs.coding_name if same_model else "safeguard-classifier",
                upstream_classifier_model_id=inputs.classifier_model,
            )
        )
        return payload, validate_litellm_config(payload)

    sidecar_cfg = SidecarConfig(
        host=DEFAULT_HOST,
        port=DEFAULT_PROXY_PORT,
        master_key=inputs.master_key,
        upstream_base_url=base_no_v1,
        upstream_api_key=inputs.magpie_key,
        classifier_base_url=openai_base,
        classifier_api_key=inputs.magpie_key,
        classifier_model=strip_provider_prefix(inputs.classifier_model),
        model_aliases={inputs.coding_name: strip_provider_prefix(inputs.upstream_model)}
        if inputs.coding_name != inputs.upstream_model
        else {},
    )
    return sidecar_cfg.to_dict(), validate_sidecar_config(sidecar_cfg)


@dataclass(kw_only=True)
class _InitCliOptions:
    engine: Annotated[
        EngineType,
        typer.Option("--engine", "-e", help="Gateway engine: litellm (recommended) or sidecar."),
    ] = "litellm"
    magpie_url: Annotated[
        str,
        typer.Option("--magpie-url", help="Magpie base URL (without or with /v1)."),
    ] = DEFAULT_MAGPIE_BASE_URL
    magpie_key: Annotated[
        str | None,
        typer.Option("--magpie-key", help="Magpie API key (or env placeholder)."),
    ] = None
    upstream_model: Annotated[
        str | None,
        typer.Option("--upstream-model", "-m", help="Upstream Magpie model ID for coding."),
    ] = None
    classifier_model: Annotated[
        str | None,
        typer.Option("--classifier-model", help="Upstream Magpie model ID for safeguard checks."),
    ] = None
    coding_name: Annotated[
        str,
        typer.Option("--coding-name", help="Exposed model_name in LiteLLM or sidecar alias."),
    ] = "my-coding-model"
    master_key: Annotated[
        str | None,
        typer.Option("--master-key", help="Local proxy key (auto-generated when omitted)."),
    ] = None
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Destination YAML config path."),
    ] = None
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip interactive prompts and use flags/defaults."),
    ] = False


def _run_init(cli_opts: _InitCliOptions) -> None:
    """Generate a validated LiteLLM or Sidecar configuration wired to Magpie."""
    dest = (
        cli_opts.config_path.expanduser()
        if cli_opts.config_path is not None
        else default_config_path(cli_opts.engine)
    )
    base_no_v1 = strip_v1_suffix(cli_opts.magpie_url)
    url_issues = validate_http_url(base_no_v1, field_name="--magpie-url")
    if url_issues:
        for issue in url_issues:
            err_console.print(f"[red][ERROR] {issue.code}: {issue.message}[/red]")
        raise typer.Exit(code=1)

    opts = _InitOptions(
        engine=cli_opts.engine,
        base_no_v1=base_no_v1,
        magpie_key=cli_opts.magpie_key,
        upstream_model=cli_opts.upstream_model,
        classifier_model=cli_opts.classifier_model,
        coding_name=cli_opts.coding_name,
        master_key=cli_opts.master_key,
        yes=cli_opts.yes,
    )
    discovered = _discover_magpie_models(base_no_v1, cli_opts.magpie_key, yes=cli_opts.yes)
    inputs = _resolve_init_inputs(opts, discovered)
    payload, issues = _build_init_payload(cli_opts.engine, base_no_v1, inputs)

    errors = [issue for issue in issues if issue.severity == "error"]
    if errors:
        for issue in errors:
            err_console.print(f"[red][ERROR] {issue.code}: {issue.message}[/red]")
        raise typer.Exit(code=1)

    written = write_yaml_file(dest, payload)
    console.print(
        f"\n[bold green]Config written:[/bold green] {written} (mode {SECURE_FILE_MODE:04o})"
    )
    console.print(f"[bold]Engine:[/bold] {cli_opts.engine}")
    console.print(f"[bold]Local master_key:[/bold] {inputs.master_key}")
    console.print(
        "[dim]Save this master_key into Claude Desktop -> Configure Third-Party Inference.[/dim]"
    )

    for issue in issues:
        console.print(f"[yellow][{issue.severity.upper()}] {issue.code}: {issue.message}[/yellow]")

    next_cmd = (
        f"cam start --engine {cli_opts.engine} --config {written}"
        if dest != default_config_path(cli_opts.engine)
        else f"cam start --engine {cli_opts.engine}"
    )
    console.print(
        Panel.fit(
            f"1. Start gateway: [cyan]{next_cmd}[/cyan]\n"
            f"2. In Claude Desktop: Developer -> Configure Third-Party Inference...\n"
            f"   Gateway URL: [cyan]{DEFAULT_PROXY_URL}[/cyan]\n"
            f"   Server-side Auto mode checks: [green]true[/green]\n"
            f"3. Run diagnostics: [cyan]cam doctor --engine {cli_opts.engine}[/cyan]\n"
            f"4. Verify safeguard_results: [cyan]cam verify --model {inputs.coding_name}[/cyan]",
            title="Next Steps",
        )
    )


_register_options_command(app, command_name="init", options_cls=_InitCliOptions, handler=_run_init)


@app.command()
def validate(
    engine: Annotated[
        EngineType | None,
        typer.Option("--engine", "-e", help="Engine config format: litellm or sidecar."),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to YAML config file."),
    ] = None,
) -> None:
    """Validate a LiteLLM or Sidecar configuration file offline."""
    chosen_engine, target = _resolve_engine_and_config(engine, config_path)
    if not target.exists():
        err_console.print(f"[red]Config file not found:[/red] {target}")
        raise typer.Exit(code=1)

    try:
        _, issues = _load_and_validate(chosen_engine, target)
    except Exception as exc:
        err_console.print(f"[red]Failed to parse {target}:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if not issues:
        console.print(
            f"[green]OK:[/green] {target} ({chosen_engine}) passed all validation checks."
        )
        return

    has_error = False
    for issue in issues:
        if issue.severity == "error":
            has_error = True
        color = "red" if issue.severity == "error" else "yellow"
        console.print(
            f"[{color}][{issue.severity.upper()}] {issue.code}: {issue.message}[/{color}]"
        )
    if has_error:
        raise typer.Exit(code=1)


def _preflight_litellm_runtime() -> LiteLLMRuntimeReport:
    litellm_rt = assess_litellm_runtime()
    status = litellm_rt.status
    if not status.installed:
        err_console.print(
            "[red]litellm not found.[/red] Install with: "
            f'[cyan]uv tool install "litellm\\[proxy,extra-proxy]>='
            f'{RECOMMENDED_LITELLM_VERSION_STR}"[/cyan] '
            "or use [cyan]--engine sidecar[/cyan]."
        )
        raise typer.Exit(code=1)
    if not status.meets_minimum:
        detail = (
            status.error
            if status.version_text is None and status.error
            else f"litellm {status.version_text} is below minimum {MIN_LITELLM_VERSION_STR}."
        )
        err_console.print(
            f"[red]{detail}[/red] Upgrade with: "
            '[cyan]uv tool install --upgrade "litellm\\[proxy,extra-proxy]>='
            f'{RECOMMENDED_LITELLM_VERSION_STR}"[/cyan]'
        )
        raise typer.Exit(code=1)
    if litellm_rt.a2a_ok is False:
        err_console.print(
            f"[red]LiteLLM {status.version_text} crashed during card_resolver import "
            r"(missing a2a-sdk from litellm\[extra-proxy]).[/red]"
            "\n"
            'Fix with: [cyan]uv tool install --force "litellm\\[proxy,extra-proxy]>='
            f'{RECOMMENDED_LITELLM_VERSION_STR}"[/cyan]'
            "\nOr run immediately without LiteLLM: [cyan]cam start --engine sidecar[/cyan]"
        )
        raise typer.Exit(code=1)
    if litellm_rt.a2a_ok is None:
        console.print(
            "[yellow][WARN] Unable to confirm litellm a2a-sdk runtime support; "
            "proceeding with startup.[/yellow]"
        )
    return litellm_rt


def _prepare_litellm_subprocess_env(
    raw: dict[str, object], litellm_rt: LiteLLMRuntimeReport
) -> dict[str, str] | None:
    loopback_only = engine_config_targets_loopback_only("litellm", raw)
    proxy_vars = detect_proxy_env_vars()
    if loopback_only:
        if proxy_vars:
            console.print(
                "[yellow]Loopback-only LiteLLM targets detected; stripping proxy env vars for "
                f"subprocess ({', '.join(proxy_vars)}).[/yellow]"
            )
        return build_clean_subprocess_env()

    if proxy_vars and has_socks_proxy_env():
        if litellm_rt.socksio_ok is False:
            console.print(
                "[yellow]Non-loopback targets with SOCKS proxy env vars detected "
                f"({', '.join(proxy_vars)}) and socksio is missing in litellm; if startup fails, "
                "run: uv tool install --force --with socksio "
                f'"litellm\\[proxy,extra-proxy]>={RECOMMENDED_LITELLM_VERSION_STR}"[/yellow]'
            )
        elif litellm_rt.socksio_ok is None:
            console.print(
                "[yellow]Non-loopback targets with SOCKS proxy env vars detected "
                f"({', '.join(proxy_vars)}); unable to confirm socksio availability in "
                "litellm.[/yellow]"
            )
    return None


@app.command()
def start(
    engine: Annotated[
        EngineType | None,
        typer.Option("--engine", "-e", help="Proxy engine to start: litellm or sidecar."),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to YAML config file."),
    ] = None,
    host: Annotated[str, typer.Option("--host", help="Bind host.")] = DEFAULT_HOST,
    port: Annotated[int, typer.Option("--port", help="Bind port.")] = DEFAULT_PROXY_PORT,
) -> None:
    """Start the configured LiteLLM Proxy or pure-Python Safeguard Sidecar."""
    chosen_engine, target = _resolve_engine_and_config(engine, config_path)
    if not target.exists():
        err_console.print(
            f"[red]Config file not found:[/red] {target}\n"
            f"Run [cyan]cam init --engine {chosen_engine}[/cyan] first."
        )
        raise typer.Exit(code=1)

    try:
        raw, issues = _load_and_validate(
            chosen_engine,
            target,
            host_override=host,
            port_override=port,
        )
    except Exception as exc:
        err_console.print(f"[red]Invalid config {target}:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    errors = [issue for issue in issues if issue.severity == "error"]
    if errors:
        for issue in errors:
            err_console.print(f"[red][ERROR] {issue.code}: {issue.message}[/red]")
        raise typer.Exit(code=1)

    if chosen_engine == "sidecar":
        cfg = SidecarConfig.from_dict(raw)
        cfg.host = host
        cfg.port = port
        console.print(
            f"[green]Starting Safeguard Sidecar[/green] on http://{cfg.host}:{cfg.port} "
            f"(upstream: {sanitize_url_for_display(cfg.upstream_base_url)}, "
            f"classifier: {cfg.classifier_model}, fail_mode: {cfg.fail_mode})"
        )
        run_sidecar_server(cfg)
        return

    litellm_rt = _preflight_litellm_runtime()
    cmd = [
        litellm_rt.status.executable_path or "litellm",
        "--config",
        str(target),
        "--host",
        host,
        "--port",
        str(port),
    ]
    sub_env = _prepare_litellm_subprocess_env(raw, litellm_rt)
    console.print(
        f"[green]Starting LiteLLM Proxy {litellm_rt.status.version_text}[/green] "
        f"on http://{host}:{port}"
    )
    proc = subprocess.run(cmd, env=sub_env, check=False)  # noqa: S603
    raise typer.Exit(code=proc.returncode)


@app.command("serve-sidecar", hidden=True)
def serve_sidecar(
    config_path: Annotated[
        Path,
        typer.Option("--config", "-c", help="Sidecar YAML config file."),
    ] = DEFAULT_SIDECAR_CONFIG_PATH,
    host: Annotated[str | None, typer.Option("--host")] = None,
    port: Annotated[int | None, typer.Option("--port")] = None,
) -> None:
    """Internal entrypoint for running the pure-Python Safeguard Sidecar directly."""
    expanded = config_path.expanduser()
    if not expanded.exists():
        err_console.print(f"[red]Config file not found:[/red] {expanded}")
        raise typer.Exit(code=1)
    try:
        raw, issues = _load_and_validate(
            "sidecar",
            expanded,
            host_override=host,
            port_override=port,
        )
    except Exception as exc:
        err_console.print(f"[red]Invalid sidecar config {expanded}:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    errors = [issue for issue in issues if issue.severity == "error"]
    if errors:
        for issue in errors:
            err_console.print(f"[red][ERROR] {issue.code}: {issue.message}[/red]")
        raise typer.Exit(code=1)

    cfg = SidecarConfig.from_dict(raw)
    if host is not None:
        cfg.host = host
    if port is not None:
        cfg.port = port
    run_sidecar_server(cfg)


def _doctor_litellm_section(
    table: Table, chosen_engine: EngineType, litellm_rt: LiteLLMRuntimeReport
) -> bool:
    info = litellm_rt.status
    if chosen_engine != "litellm":
        note = (
            f"Installed ({info.version_text}), not required in sidecar mode"
            if info.installed
            else "Not installed (not required in sidecar mode)"
        )
        table.add_row("LiteLLM CLI", "[cyan]INFO[/cyan]", note)
        return False

    if not info.installed:
        table.add_row(
            "LiteLLM CLI",
            "[red]MISSING[/red]",
            f"Install litellm\\[proxy,extra-proxy]>={RECOMMENDED_LITELLM_VERSION_STR}",
        )
        return True
    if not info.meets_minimum:
        msg = (
            info.error
            if info.version_text is None and info.error
            else f"{info.version_text} (< {MIN_LITELLM_VERSION_STR} required)"
        )
        label = "[red]VERSION ERROR[/red]" if info.version_text is None else "[red]TOO OLD[/red]"
        table.add_row("LiteLLM Version", label, msg)
        return True
    if litellm_rt.a2a_ok is False:
        table.add_row(
            "LiteLLM Runtime",
            "[red]MISSING EXTRA[/red]",
            f"{info.version_text} missing a2a-sdk (card_resolver TypeError). "
            'Fix: uv tool install --force "litellm\\[proxy,extra-proxy]>='
            f'{RECOMMENDED_LITELLM_VERSION_STR}"',
        )
        return True
    if litellm_rt.a2a_ok is None:
        table.add_row(
            "LiteLLM Runtime",
            "[yellow]WARN[/yellow]",
            f"{info.version_text} installed, unable to confirm a2a-sdk runtime",
        )
        return False
    if not info.meets_recommended:
        table.add_row(
            "LiteLLM Version",
            "[yellow]WARN[/yellow]",
            f"{info.version_text} ({RECOMMENDED_LITELLM_VERSION_STR} LTS recommended)",
        )
        return False
    table.add_row(
        "LiteLLM Version", "[green]OK[/green]", f"{info.version_text} ({info.executable_path})"
    )
    return False


def _doctor_config_section(
    table: Table, chosen_engine: EngineType, target: Path
) -> tuple[bool, str | None, bool | None]:
    if not target.exists():
        table.add_row("Gateway Config", "[red]MISSING[/red]", f"{target} does not exist")
        return True, None, None
    try:
        raw_cfg, issues = _load_and_validate(chosen_engine, target)
        loopback_only = engine_config_targets_loopback_only(chosen_engine, raw_cfg)
        master_key, _ = _extract_proxy_defaults_from_raw(
            chosen_engine, raw_cfg, config_label=target
        )
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        table.add_row("Gateway Config", "[red]ERROR[/red]", str(exc))
        return True, None, None

    errors = [i for i in issues if i.severity == "error"]
    warns = [i for i in issues if i.severity == "warning"]
    if errors:
        combined = [f"{e.code}: {e.message}" for e in errors]
        combined.extend(f"[WARN] {w.code}: {w.message}" for w in warns)
        table.add_row("Gateway Config", "[red]ERROR[/red]", "; ".join(combined))
        return True, master_key, loopback_only
    if warns:
        table.add_row(
            "Gateway Config",
            "[yellow]WARN[/yellow]",
            "; ".join(f"{w.code}: {w.message}" for w in warns),
        )
        return False, master_key, loopback_only
    table.add_row(
        "Gateway Config",
        "[green]OK[/green]",
        f"{target} (master_key: {mask_secret(master_key)})",
    )
    return False, master_key, loopback_only


def _doctor_proxy_env_section(
    table: Table,
    chosen_engine: EngineType,
    litellm_rt: LiteLLMRuntimeReport,
    *,
    loopback_only: bool | None,
) -> bool:
    proxy_vars = detect_proxy_env_vars()
    if not proxy_vars:
        table.add_row("Proxy Environment", "[green]OK[/green]", "No proxy env vars detected")
        return False

    var_names = ", ".join(proxy_vars)
    if loopback_only is None:
        table.add_row(
            "Proxy Environment",
            "[yellow]UNKNOWN[/yellow]",
            f"PROXY_ENVIRONMENT: detected ({var_names}); "
            "cannot confirm loopback-only targets until config is valid",
        )
        return False
    if loopback_only:
        table.add_row(
            "Proxy Environment",
            "[green]AUTO-ISOLATED[/green]",
            f"PROXY_ENVIRONMENT: detected ({var_names}); "
            "auto-bypassed for loopback targets (no action needed)",
        )
        return False

    _, unreachable_vars = check_configured_proxy_reachability()
    if unreachable_vars:
        table.add_row(
            "Proxy Environment",
            "[yellow]ACTION NEEDED[/yellow]",
            f"PROXY_ENVIRONMENT: unreachable proxy ({', '.join(unreachable_vars)}) "
            "for non-loopback targets",
        )
        return True
    if chosen_engine == "litellm" and has_socks_proxy_env():
        if litellm_rt.socksio_ok is False:
            table.add_row(
                "Proxy Environment",
                "[yellow]ACTION NEEDED[/yellow]",
                f"PROXY_ENVIRONMENT: SOCKS env ({var_names}) active and litellm lacks "
                "socksio; run: uv tool install --force --with socksio "
                f'"litellm\\[proxy,extra-proxy]>={RECOMMENDED_LITELLM_VERSION_STR}"',
            )
            return True
        if litellm_rt.socksio_ok is None:
            table.add_row(
                "Proxy Environment",
                "[yellow]WARN[/yellow]",
                f"PROXY_ENVIRONMENT: SOCKS env ({var_names}) active; "
                "unable to confirm socksio availability in litellm",
            )
            return False
        table.add_row(
            "Proxy Environment",
            "[green]OK[/green]",
            f"PROXY_ENVIRONMENT: proxy ({var_names}) reachable and socksio ready",
        )
        return False

    table.add_row(
        "Proxy Environment",
        "[green]OK[/green]",
        f"PROXY_ENVIRONMENT: proxy ({var_names}) reachable for non-loopback targets",
    )
    return False


def _doctor_endpoints_section(
    table: Table, magpie_url: str, proxy_url: str, master_key: str | None
) -> bool:
    async def _probe_endpoints() -> tuple[ModelDiscoveryResult, ModelDiscoveryResult]:
        return await discover_gateway_models(magpie_url), await discover_gateway_models(
            proxy_url, api_key=master_key
        )

    safe_magpie_url = sanitize_url_for_display(magpie_url)
    safe_proxy_url = sanitize_url_for_display(proxy_url)
    magpie_res, proxy_res = asyncio.run(_probe_endpoints())
    failed = False

    if magpie_res.reachable and magpie_res.status_code == HTTP_OK:
        table.add_row(
            "Magpie Upstream",
            "[green]OK[/green]",
            f"{safe_magpie_url} ({len(magpie_res.models)} models)",
        )
    elif magpie_res.reachable:
        table.add_row(
            "Magpie Upstream",
            "[yellow]WARN[/yellow]",
            f"{safe_magpie_url} returned HTTP {magpie_res.status_code} (auth key may be required)",
        )
    else:
        failed = True
        table.add_row(
            "Magpie Upstream",
            "[red]DOWN[/red]",
            f"{safe_magpie_url} unreachable ({magpie_res.error})",
        )

    if proxy_res.reachable and proxy_res.status_code == HTTP_OK:
        table.add_row(
            "Local Proxy", "[green]OK[/green]", f"{safe_proxy_url} ({len(proxy_res.models)} models)"
        )
    elif proxy_res.reachable:
        table.add_row(
            "Local Proxy",
            "[yellow]WARN[/yellow]",
            f"{safe_proxy_url} returned HTTP {proxy_res.status_code}",
        )
    else:
        table.add_row(
            "Local Proxy",
            "[yellow]STOPPED[/yellow]",
            f"{safe_proxy_url} not listening ({proxy_res.error})",
        )
    return failed


def _doctor_claude_settings_section(table: Table) -> bool:
    settings_report = inspect_claude_code_settings()
    if settings_report.error:
        table.add_row("Claude settings.json", "[red]ACTION NEEDED[/red]", settings_report.error)
        return True
    if settings_report.disables_server_checks:
        table.add_row(
            "Claude settings.json",
            "[red]DISABLED[/red]",
            f"CLAUDE_CODE_AUTO_MODE_SERVER={settings_report.server_check_override!r} in "
            f"{settings_report.path} (triggers {BUILTIN_CLASSIFIER_DEPRECATION_DATE} warning). "
            "Run: cam claude-config --fix-settings remove",
        )
        return True
    if settings_report.exists:
        table.add_row(
            "Claude settings.json",
            "[green]OK[/green]",
            f"No server-check disable override in {settings_report.path}",
        )
        return False
    table.add_row(
        "Claude settings.json",
        "[green]OK[/green]",
        f"{settings_report.path} absent (default server-side checks)",
    )
    return False


def _doctor_desktop_3p_section(table: Table, proxy_url: str) -> bool:
    desktop_report = inspect_claude_desktop_3p()
    safe_proxy_url = sanitize_url_for_display(proxy_url)
    if not desktop_report.exists:
        if desktop_report.parse_errors or desktop_report.managed_server_checks is False:
            problems = [*desktop_report.parse_errors]
            if desktop_report.managed_server_checks is False:
                problems.append("MDM plist sets inferenceGatewayAutoModeServerChecks=false")
            table.add_row("Claude Desktop 3P", "[red]ACTION NEEDED[/red]", "; ".join(problems))
            return True
        table.add_row(
            "Claude Desktop 3P",
            "[yellow]ACTION NEEDED[/yellow]",
            f"{desktop_report.config_dir} not found; cannot confirm Gateway URL {safe_proxy_url}",
        )
        return False

    issues_3p: list[str] = [*desktop_report.parse_errors]
    url_ok, url_reason = assess_desktop_gateway_url(
        desktop_report.gateway_url, expected_proxy_url=proxy_url
    )
    if not url_ok and url_reason:
        issues_3p.append(url_reason)
    if desktop_report.server_checks_enabled is False:
        issues_3p.append("inferenceGatewayAutoModeServerChecks=false")
    if desktop_report.managed_server_checks is False:
        issues_3p.append("MDM plist sets inferenceGatewayAutoModeServerChecks=false")
    if issues_3p:
        table.add_row("Claude Desktop 3P", "[red]ACTION NEEDED[/red]", "; ".join(issues_3p))
        return True

    checks_label = (
        str(desktop_report.server_checks_enabled)
        if desktop_report.server_checks_enabled is not None
        else "enabled (default)"
    )
    table.add_row(
        "Claude Desktop 3P",
        "[green]OK[/green]",
        f"url={desktop_report.gateway_url}, serverChecks={checks_label}",
    )
    return False


def _doctor_launch_agent_section(table: Table) -> None:
    svc = get_launch_agent_status()
    if svc.installed and svc.loaded:
        table.add_row(
            "LaunchAgent", "[green]RUNNING[/green]", f"PID={svc.pid} ({svc.plist_path.name})"
        )
    elif svc.installed:
        table.add_row(
            "LaunchAgent", "[yellow]INSTALLED[/yellow]", f"Not currently loaded ({svc.plist_path})"
        )
    else:
        table.add_row(
            "LaunchAgent",
            "[cyan]INFO[/cyan]",
            "Not installed (run `cam service install` to auto-start)",
        )


@app.command()
def doctor(
    engine: Annotated[
        EngineType | None,
        typer.Option("--engine", "-e", help="Engine to diagnose: litellm or sidecar."),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to config file."),
    ] = None,
    magpie_url: Annotated[
        str,
        typer.Option("--magpie-url", help="Magpie base URL."),
    ] = DEFAULT_MAGPIE_BASE_URL,
    proxy_url: Annotated[
        str,
        typer.Option("--proxy-url", help="Local LiteLLM/Sidecar URL."),
    ] = DEFAULT_PROXY_URL,
) -> None:
    """Inspect environment, config alignment, Magpie, proxy, and Claude settings."""
    chosen_engine, target = _resolve_engine_and_config(engine, config_path, allow_parse_error=True)
    table = Table(title=f"Claude Auto Mode Doctor ({chosen_engine})")
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Details")

    litellm_rt = assess_litellm_runtime()
    litellm_failed = _doctor_litellm_section(table, chosen_engine, litellm_rt)
    cfg_failed, master_key, loopback_only = _doctor_config_section(table, chosen_engine, target)
    proxy_failed = _doctor_proxy_env_section(
        table, chosen_engine, litellm_rt, loopback_only=loopback_only
    )
    endpoint_failed = _doctor_endpoints_section(table, magpie_url, proxy_url, master_key)
    settings_failed = _doctor_claude_settings_section(table)
    desktop_failed = _doctor_desktop_3p_section(table, proxy_url)
    _doctor_launch_agent_section(table)

    console.print(table)
    if any(
        (
            litellm_failed,
            cfg_failed,
            proxy_failed,
            endpoint_failed,
            settings_failed,
            desktop_failed,
        )
    ):
        raise typer.Exit(code=1)


@dataclass(kw_only=True)
class _VerifyCliOptions:
    model: Annotated[
        str | None,
        typer.Option("--model", "-m", help="Model name exposed by the proxy."),
    ] = None
    proxy_url: Annotated[
        str,
        typer.Option("--url", help="Proxy base URL."),
    ] = DEFAULT_PROXY_URL
    api_key: Annotated[
        str | None,
        typer.Option("--api-key", help="Proxy master_key / Bearer token."),
    ] = None
    engine: Annotated[
        EngineType | None,
        typer.Option("--engine", "-e", help="Read defaults from litellm or sidecar config."),
    ] = None
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Config path to infer api_key/model from."),
    ] = None
    stream: Annotated[
        bool,
        typer.Option("--stream/--no-stream", help="Test streaming SSE (default) or JSON mode."),
    ] = True
    both: Annotated[
        bool,
        typer.Option("--both", help="Verify both streaming SSE and non-streaming JSON responses."),
    ] = False


def _run_verify(opts: _VerifyCliOptions) -> None:
    """Run a live synthetic /v1/messages probe to verify safeguard_results delivery."""
    chosen_engine, target_cfg = _resolve_engine_and_config(opts.engine, opts.config_path)
    if opts.config_path is not None and not target_cfg.exists():
        err_console.print(f"[red]Config file not found:[/red] {target_cfg}")
        raise typer.Exit(code=1)
    try:
        cfg_key, cfg_model = _extract_proxy_defaults(chosen_engine, target_cfg, strict=True)
    except Exception as exc:
        err_console.print(f"[red]Invalid config {target_cfg}:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    resolved_key = opts.api_key or cfg_key
    resolved_model = opts.model or cfg_model or "my-coding-model"

    modes = [True, False] if opts.both else [opts.stream]
    all_ok = True

    async def _run_all() -> list[SafeguardProbeResult]:
        return [
            await verify_safeguard_roundtrip(
                proxy_base_url=opts.proxy_url,
                model=resolved_model,
                options=SafeguardProbeOptions(api_key=resolved_key, stream=mode),
            )
            for mode in modes
        ]

    for res in asyncio.run(_run_all()):
        label = "SSE stream" if res.stream else "Non-stream JSON"
        if res.ok:
            console.print(
                f"[green][PASS][/green] {label} | status={res.safeguard_status} | "
                f"tool_uses={res.tool_use_count} | latency={res.elapsed_seconds:.2f}s"
            )
            if res.tool_verdicts:
                console.print(
                    "       verdicts: " + json.dumps(res.tool_verdicts, ensure_ascii=False)
                )
        else:
            all_ok = False
            err_console.print(
                f"[red][FAIL][/red] {label} | latency={res.elapsed_seconds:.2f}s | {res.error}"
            )
        for warn in res.warnings:
            console.print(f"[yellow][WARN][/yellow] {warn}")

    if not all_ok:
        raise typer.Exit(code=1)


_register_options_command(
    app, command_name="verify", options_cls=_VerifyCliOptions, handler=_run_verify
)


@app.command("claude-config")
def claude_config(
    fix_settings: Annotated[
        str | None,
        typer.Option(
            "--fix-settings",
            help="Safely update ~/.claude/settings.json with backup: 'remove' or 'enable'.",
        ),
    ] = None,
) -> None:
    """Inspect Claude Code ~/.claude/settings.json and Claude Desktop 3P configuration."""
    if fix_settings is not None:
        if fix_settings not in ("remove", "enable"):
            err_console.print("[red]--fix-settings must be 'remove' or 'enable'.[/red]")
            raise typer.Exit(code=1)
        try:
            backup = fix_claude_code_settings(action=fix_settings)
        except Exception as exc:
            err_console.print(f"[red]Failed to update ~/.claude/settings.json:[/red] {exc}")
            raise typer.Exit(code=1) from exc
        if backup is not None:
            console.print(f"[green]Updated ~/.claude/settings.json[/green] (backup: {backup})")
        else:
            console.print("[green]No conflicting ~/.claude/settings.json update needed.[/green]")

    settings_report = inspect_claude_code_settings()
    desktop_report = inspect_claude_desktop_3p()

    console.print(
        Panel(
            f"Path: {settings_report.path}\n"
            f"Exists: {settings_report.exists}\n"
            f"CLAUDE_CODE_AUTO_MODE_SERVER: {settings_report.server_check_override or '<unset>'}\n"
            f"Disables server checks: {settings_report.disables_server_checks}",
            title="Claude Code settings.json",
        )
    )
    console.print(
        Panel(
            f"Config Dir: {desktop_report.config_dir}\n"
            f"Exists: {desktop_report.exists}\n"
            f"Active Profile: {desktop_report.active_profile_path or '<none>'}\n"
            f"Gateway URL: {desktop_report.gateway_url or '<encrypted or unset>'}\n"
            f"Server Checks Enabled: {desktop_report.server_checks_enabled}\n"
            f"MDM Managed Plist Present: {desktop_report.managed_plist_present}\n"
            + (
                "\n".join(f"Error: {e}" for e in desktop_report.parse_errors) + "\n"
                if desktop_report.parse_errors
                else ""
            )
            + (
                "\n".join(f"Note: {n}" for n in desktop_report.notes)
                if desktop_report.notes
                else ""
            ),
            title="Claude Desktop 3P (Read-Only)",
        )
    )


@service_app.command("print-plist")
def service_print_plist(
    engine: Annotated[EngineType | None, typer.Option("--engine", "-e")] = None,
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    host: Annotated[str, typer.Option("--host")] = DEFAULT_HOST,
    port: Annotated[int, typer.Option("--port")] = DEFAULT_PROXY_PORT,
) -> None:
    """Render the macOS LaunchAgent plist to stdout without installing it."""
    chosen_engine, target = _resolve_engine_and_config(engine, config_path)
    if not target.exists():
        err_console.print(f"[red]Config file not found:[/red] {target}")
        raise typer.Exit(code=1)
    try:
        spec = prepare_launch_agent_spec(
            engine=chosen_engine,
            config_path=target,
            options=LaunchAgentOptions(
                host=host,
                port=port,
                allow_missing_litellm_bin=True,
            ),
        )
    except Exception as exc:
        err_console.print(f"[red]Invalid LaunchAgent configuration:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    typer.echo(spec.plist_bytes.decode("utf-8"))


@dataclass(kw_only=True)
class _ServiceInstallCliOptions:
    engine: Annotated[EngineType | None, typer.Option("--engine", "-e")] = None
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None
    host: Annotated[str, typer.Option("--host")] = DEFAULT_HOST
    port: Annotated[int, typer.Option("--port")] = DEFAULT_PROXY_PORT
    no_load: Annotated[
        bool,
        typer.Option("--no-load", help="Write plist only without launchctl."),
    ] = False
    allow_unverified_runtime: Annotated[
        bool,
        typer.Option(
            "--allow-unverified-runtime",
            help="Install LaunchAgent even when LiteLLM a2a-sdk support cannot be probed.",
        ),
    ] = False


def _run_service_install(opts: _ServiceInstallCliOptions) -> None:
    """Install and start the macOS LaunchAgent background service."""
    chosen_engine, target = _resolve_engine_and_config(opts.engine, opts.config_path)
    if not target.exists():
        err_console.print(f"[red]Config file not found:[/red] {target}")
        raise typer.Exit(code=1)
    try:
        plist_file = install_launch_agent(
            engine=chosen_engine,
            config_path=target,
            options=LaunchAgentOptions(
                host=opts.host,
                port=opts.port,
                load_now=not opts.no_load,
                allow_unverified_runtime=opts.allow_unverified_runtime,
            ),
        )
    except Exception as exc:
        err_console.print(f"[red]Failed to install LaunchAgent:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Installed LaunchAgent:[/green] {plist_file}")


_register_options_command(
    service_app,
    command_name="install",
    options_cls=_ServiceInstallCliOptions,
    handler=_run_service_install,
)


@service_app.command("uninstall")
def service_uninstall() -> None:
    """Unload and remove the macOS LaunchAgent."""
    try:
        removed = uninstall_launch_agent()
    except Exception as exc:
        err_console.print(f"[red]Failed to uninstall LaunchAgent:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    if removed:
        console.print("[green]LaunchAgent unloaded and removed.[/green]")
    else:
        console.print("[yellow]LaunchAgent plist was not present.[/yellow]")


@service_app.command("status")
def service_status() -> None:
    """Show macOS LaunchAgent status and log file paths."""
    status = get_launch_agent_status()
    console.print(
        Panel(
            f"Plist: {status.plist_path}\n"
            f"Installed: {status.installed}\n"
            f"Loaded: {status.loaded}\n"
            f"PID: {status.pid or '<none>'}\n"
            f"Stdout Log: {status.stdout_log}\n"
            f"Stderr Log: {status.stderr_log}",
            title="LaunchAgent Status",
        )
    )


@service_app.command("logs")
def service_logs(
    lines: Annotated[int, typer.Option("--lines", "-n", help="Tail N lines per log file.")] = 40,
) -> None:
    """Show recent proxy logs with secrets redacted."""
    logs = read_recent_logs(lines=lines)
    for filename, entries in logs.items():
        console.print(f"\n[bold cyan]=== {filename} ===[/bold cyan]")
        if not entries:
            console.print("[dim](empty or missing)[/dim]")
        else:
            for line in entries:
                typer.echo(line)
