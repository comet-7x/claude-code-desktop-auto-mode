"""CLI entrypoint for claude-code-desktop-auto-mode (claude-auto-mode / cam)."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from claude_auto_mode import __version__
from claude_auto_mode.claude_inspector import (
    assess_desktop_gateway_url,
    fix_claude_code_settings,
    inspect_claude_code_settings,
    inspect_claude_desktop_3p,
)
from claude_auto_mode.config import (
    EngineType,
    SidecarConfig,
    ValidationIssue,
    build_clean_subprocess_env,
    build_litellm_config,
    default_config_path,
    detect_config_engine,
    detect_proxy_env_vars,
    engine_config_targets_loopback_only,
    generate_master_key,
    has_socks_proxy_env,
    load_yaml_file,
    mask_secret,
    sanitize_url_for_display,
    strip_provider_prefix,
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
)
from claude_auto_mode.probe import (
    ModelDiscoveryResult,
    SafeguardProbeResult,
    assess_litellm_runtime,
    check_configured_proxy_reachability,
    discover_gateway_models,
    verify_safeguard_roundtrip,
)
from claude_auto_mode.safeguard.server import run_sidecar_server
from claude_auto_mode.service import (
    get_launch_agent_status,
    install_launch_agent,
    prepare_launch_agent_spec,
    read_recent_logs,
    uninstall_launch_agent,
)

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


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"claude-auto-mode {__version__}")
        raise typer.Exit()


@app.callback()
def main(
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


@app.command()
def init(
    engine: Annotated[
        EngineType,
        typer.Option("--engine", "-e", help="Gateway engine: litellm (recommended) or sidecar."),
    ] = "litellm",
    magpie_url: Annotated[
        str,
        typer.Option("--magpie-url", help="Magpie base URL (without or with /v1)."),
    ] = DEFAULT_MAGPIE_BASE_URL,
    magpie_key: Annotated[
        str | None,
        typer.Option("--magpie-key", help="Magpie API key (or env placeholder)."),
    ] = None,
    upstream_model: Annotated[
        str | None,
        typer.Option("--upstream-model", "-m", help="Upstream Magpie model ID for coding."),
    ] = None,
    classifier_model: Annotated[
        str | None,
        typer.Option("--classifier-model", help="Upstream Magpie model ID for safeguard checks."),
    ] = None,
    coding_name: Annotated[
        str,
        typer.Option("--coding-name", help="Exposed model_name in LiteLLM or sidecar alias."),
    ] = "my-coding-model",
    master_key: Annotated[
        str | None,
        typer.Option("--master-key", help="Local proxy key (auto-generated when omitted)."),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Destination YAML config path."),
    ] = None,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip interactive prompts and use flags/defaults."),
    ] = False,
) -> None:
    """Generate a validated LiteLLM or Sidecar configuration wired to Magpie."""
    dest = config_path.expanduser() if config_path is not None else default_config_path(engine)
    base_no_v1 = magpie_url.strip().rstrip("/").removesuffix("/v1")
    url_issues = validate_http_url(base_no_v1, field_name="--magpie-url")
    if url_issues:
        for issue in url_issues:
            err_console.print(f"[red][ERROR] {issue.code}: {issue.message}[/red]")
        raise typer.Exit(code=1)
    openai_base = f"{base_no_v1}/v1"
    safe_base = sanitize_url_for_display(base_no_v1)

    discovered: list[str] = []
    discovery = asyncio.run(discover_gateway_models(base_no_v1, api_key=magpie_key))
    if discovery.reachable and discovery.models:
        discovered = discovery.models
        console.print(
            f"[green]Discovered {len(discovered)} model(s) from Magpie ({safe_base}):[/green] "
            + ", ".join(discovered[:8])
            + (" ..." if len(discovered) > 8 else "")
        )
    elif not yes:
        console.print(
            f"[yellow]Could not query models from {safe_base} "
            f"({discovery.error or 'unreachable'}). Proceeding with manual input.[/yellow]"
        )

    default_upstream = upstream_model or (discovered[0] if discovered else "gpt-5")
    if not yes:
        resolved_upstream = str(
            typer.prompt("Magpie upstream coding model ID", default=default_upstream)
        )
        resolved_classifier = str(
            typer.prompt(
                "Magpie safeguard classifier model ID (fast model recommended)",
                default=classifier_model or resolved_upstream,
            )
        )
        if engine == "litellm":
            coding_name = str(typer.prompt("Exposed LiteLLM model_name", default=coding_name))
        if magpie_key is None:
            resolved_magpie_key = str(
                typer.prompt(
                    "Magpie API key",
                    default="magpie-local-key",
                    hide_input=True,
                )
            )
        else:
            resolved_magpie_key = magpie_key
    else:
        resolved_upstream = default_upstream
        resolved_classifier = classifier_model or resolved_upstream
        resolved_magpie_key = magpie_key or os.environ.get("MAGPIE_API_KEY", "magpie-local-key")

    resolved_master_key = master_key or generate_master_key(
        "sk-local-litellm" if engine == "litellm" else "sk-local-sidecar"
    )

    if engine == "litellm":
        same_model = strip_provider_prefix(resolved_classifier) == strip_provider_prefix(
            resolved_upstream
        )
        payload = build_litellm_config(
            coding_model_name=coding_name,
            upstream_coding_model_id=resolved_upstream,
            magpie_openai_base_url=openai_base,
            magpie_api_key=resolved_magpie_key,
            master_key=resolved_master_key,
            classifier_model_name=coding_name if same_model else "safeguard-classifier",
            upstream_classifier_model_id=resolved_classifier,
        )
        issues = validate_litellm_config(payload)
    else:
        sidecar_cfg = SidecarConfig(
            host=DEFAULT_HOST,
            port=DEFAULT_PROXY_PORT,
            master_key=resolved_master_key,
            upstream_base_url=base_no_v1,
            upstream_api_key=resolved_magpie_key,
            classifier_base_url=openai_base,
            classifier_api_key=resolved_magpie_key,
            classifier_model=strip_provider_prefix(resolved_classifier),
            model_aliases={coding_name: strip_provider_prefix(resolved_upstream)}
            if coding_name != resolved_upstream
            else {},
        )
        payload = sidecar_cfg.to_dict()
        issues = validate_sidecar_config(sidecar_cfg)

    errors = [issue for issue in issues if issue.severity == "error"]
    if errors:
        for issue in errors:
            err_console.print(f"[red][ERROR] {issue.code}: {issue.message}[/red]")
        raise typer.Exit(code=1)

    written = write_yaml_file(dest, payload)
    console.print(f"\n[bold green]Config written:[/bold green] {written} (mode 0600)")
    console.print(f"[bold]Engine:[/bold] {engine}")
    console.print(f"[bold]Local master_key:[/bold] {resolved_master_key}")
    console.print(
        "[dim]Save this master_key into Claude Desktop -> Configure Third-Party Inference.[/dim]"
    )

    for issue in issues:
        console.print(f"[yellow][{issue.severity.upper()}] {issue.code}: {issue.message}[/yellow]")

    next_cmd = (
        f"cam start --engine {engine} --config {written}"
        if dest != default_config_path(engine)
        else f"cam start --engine {engine}"
    )
    console.print(
        Panel.fit(
            f"1. Start gateway: [cyan]{next_cmd}[/cyan]\n"
            f"2. In Claude Desktop: Developer -> Configure Third-Party Inference...\n"
            f"   Gateway URL: [cyan]{DEFAULT_PROXY_URL}[/cyan]\n"
            f"   Server-side Auto mode checks: [green]true[/green]\n"
            f"3. Run diagnostics: [cyan]cam doctor --engine {engine}[/cyan]\n"
            f"4. Verify safeguard_results: [cyan]cam verify --model {coding_name}[/cyan]",
            title="Next Steps",
        )
    )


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

    litellm_rt = assess_litellm_runtime()
    status = litellm_rt.status
    if not status.installed:
        err_console.print(
            "[red]litellm not found.[/red] Install with: "
            r'[cyan]uv tool install "litellm\[proxy,extra-proxy]>=1.108.0"[/cyan] '
            "or use [cyan]--engine sidecar[/cyan]."
        )
        raise typer.Exit(code=1)
    if not status.meets_minimum:
        detail = (
            status.error
            if status.version_text is None and status.error
            else f"litellm {status.version_text} is below minimum 1.107.0."
        )
        err_console.print(
            f"[red]{detail}[/red] Upgrade with: "
            r'[cyan]uv tool install --upgrade "litellm\[proxy,extra-proxy]>=1.108.0"[/cyan]'
        )
        raise typer.Exit(code=1)

    if litellm_rt.a2a_ok is False:
        err_console.print(
            f"[red]LiteLLM {status.version_text} crashed during card_resolver import "
            r"(missing a2a-sdk from litellm\[extra-proxy]).[/red]"
            "\n"
            r'Fix with: [cyan]uv tool install --force "litellm\[proxy,extra-proxy]>=1.108.0"[/cyan]'
            "\nOr run immediately without LiteLLM: [cyan]cam start --engine sidecar[/cyan]"
        )
        raise typer.Exit(code=1)
    if litellm_rt.a2a_ok is None:
        console.print(
            "[yellow][WARN] Unable to confirm litellm a2a-sdk runtime support; "
            "proceeding with startup.[/yellow]"
        )

    cmd = [
        status.executable_path or "litellm",
        "--config",
        str(target),
        "--host",
        host,
        "--port",
        str(port),
    ]
    loopback_only = engine_config_targets_loopback_only("litellm", raw)
    proxy_vars = detect_proxy_env_vars()
    sub_env: dict[str, str] | None = None
    if loopback_only:
        if proxy_vars:
            console.print(
                "[yellow]Loopback-only LiteLLM targets detected; stripping proxy env vars for "
                f"subprocess ({', '.join(proxy_vars)}).[/yellow]"
            )
        sub_env = build_clean_subprocess_env()
    elif proxy_vars and has_socks_proxy_env():
        if litellm_rt.socksio_ok is False:
            console.print(
                "[yellow]Non-loopback targets with SOCKS proxy env vars detected "
                f"({', '.join(proxy_vars)}) and socksio is missing in litellm; if startup fails, "
                "run: uv tool install --force --with socksio "
                r'"litellm\[proxy,extra-proxy]>=1.108.0"[/yellow]'
            )
        elif litellm_rt.socksio_ok is None:
            console.print(
                "[yellow]Non-loopback targets with SOCKS proxy env vars detected "
                f"({', '.join(proxy_vars)}); unable to confirm socksio availability in "
                "litellm.[/yellow]"
            )

    console.print(
        f"[green]Starting LiteLLM Proxy {status.version_text}[/green] on http://{host}:{port}"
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

    has_failures = False

    # 1. LiteLLM check
    litellm_rt = assess_litellm_runtime()
    litellm_info = litellm_rt.status
    if chosen_engine == "litellm":
        if not litellm_info.installed:
            has_failures = True
            table.add_row(
                "LiteLLM CLI",
                "[red]MISSING[/red]",
                r"Install litellm\[proxy,extra-proxy]>=1.108.0",
            )
        elif not litellm_info.meets_minimum:
            has_failures = True
            msg = (
                litellm_info.error
                if litellm_info.version_text is None and litellm_info.error
                else f"{litellm_info.version_text} (< 1.107.0 required)"
            )
            table.add_row(
                "LiteLLM Version",
                "[red]VERSION ERROR[/red]"
                if litellm_info.version_text is None
                else "[red]TOO OLD[/red]",
                msg,
            )
        elif litellm_rt.a2a_ok is False:
            has_failures = True
            table.add_row(
                "LiteLLM Runtime",
                "[red]MISSING EXTRA[/red]",
                f"{litellm_info.version_text} missing a2a-sdk (card_resolver TypeError). "
                r'Fix: uv tool install --force "litellm\[proxy,extra-proxy]>=1.108.0"',
            )
        elif litellm_rt.a2a_ok is None:
            table.add_row(
                "LiteLLM Runtime",
                "[yellow]WARN[/yellow]",
                f"{litellm_info.version_text} installed, unable to confirm a2a-sdk runtime",
            )
        elif not litellm_info.meets_recommended:
            table.add_row(
                "LiteLLM Version",
                "[yellow]WARN[/yellow]",
                f"{litellm_info.version_text} (1.108.0 LTS recommended)",
            )
        else:
            table.add_row(
                "LiteLLM Version",
                "[green]OK[/green]",
                f"{litellm_info.version_text} ({litellm_info.executable_path})",
            )
    else:
        note = (
            f"Installed ({litellm_info.version_text}), not required in sidecar mode"
            if litellm_info.installed
            else "Not installed (not required in sidecar mode)"
        )
        table.add_row("LiteLLM CLI", "[cyan]INFO[/cyan]", note)

    # 2. Config validation
    master_key: str | None = None
    loopback_only: bool | None = None
    if not target.exists():
        has_failures = True
        table.add_row("Gateway Config", "[red]MISSING[/red]", f"{target} does not exist")
    else:
        try:
            raw_cfg, issues = _load_and_validate(chosen_engine, target)
            loopback_only = engine_config_targets_loopback_only(chosen_engine, raw_cfg)
            master_key, _ = _extract_proxy_defaults_from_raw(
                chosen_engine, raw_cfg, config_label=target
            )
            errors = [i for i in issues if i.severity == "error"]
            warns = [i for i in issues if i.severity == "warning"]
            if errors:
                has_failures = True
                combined = [f"{e.code}: {e.message}" for e in errors]
                combined.extend(f"[WARN] {w.code}: {w.message}" for w in warns)
                table.add_row("Gateway Config", "[red]ERROR[/red]", "; ".join(combined))
            elif warns:
                table.add_row(
                    "Gateway Config",
                    "[yellow]WARN[/yellow]",
                    "; ".join(f"{w.code}: {w.message}" for w in warns),
                )
            else:
                table.add_row(
                    "Gateway Config",
                    "[green]OK[/green]",
                    f"{target} (master_key: {mask_secret(master_key)})",
                )
        except Exception as exc:
            has_failures = True
            table.add_row("Gateway Config", "[red]ERROR[/red]", str(exc))

    # 3. Proxy environment check (print names only, never values/credentials)
    proxy_vars = detect_proxy_env_vars()
    if proxy_vars:
        var_names = ", ".join(proxy_vars)
        if loopback_only is None:
            table.add_row(
                "Proxy Environment",
                "[yellow]UNKNOWN[/yellow]",
                f"PROXY_ENVIRONMENT: detected ({var_names}); "
                "cannot confirm loopback-only targets until config is valid",
            )
        elif loopback_only:
            table.add_row(
                "Proxy Environment",
                "[green]AUTO-ISOLATED[/green]",
                f"PROXY_ENVIRONMENT: detected ({var_names}); "
                "auto-bypassed for loopback targets (no action needed)",
            )
        else:
            _, unreachable_vars = check_configured_proxy_reachability()
            if unreachable_vars:
                has_failures = True
                table.add_row(
                    "Proxy Environment",
                    "[yellow]ACTION NEEDED[/yellow]",
                    f"PROXY_ENVIRONMENT: unreachable proxy ({', '.join(unreachable_vars)}) "
                    "for non-loopback targets",
                )
            elif chosen_engine == "litellm" and has_socks_proxy_env():
                if litellm_rt.socksio_ok is False:
                    has_failures = True
                    table.add_row(
                        "Proxy Environment",
                        "[yellow]ACTION NEEDED[/yellow]",
                        f"PROXY_ENVIRONMENT: SOCKS env ({var_names}) active and litellm lacks "
                        "socksio; run: uv tool install --force --with socksio "
                        r'"litellm\[proxy,extra-proxy]>=1.108.0"',
                    )
                elif litellm_rt.socksio_ok is None:
                    table.add_row(
                        "Proxy Environment",
                        "[yellow]WARN[/yellow]",
                        f"PROXY_ENVIRONMENT: SOCKS env ({var_names}) active; "
                        "unable to confirm socksio availability in litellm",
                    )
                else:
                    table.add_row(
                        "Proxy Environment",
                        "[green]OK[/green]",
                        f"PROXY_ENVIRONMENT: proxy ({var_names}) reachable and socksio ready",
                    )
            else:
                table.add_row(
                    "Proxy Environment",
                    "[green]OK[/green]",
                    f"PROXY_ENVIRONMENT: proxy ({var_names}) reachable for non-loopback targets",
                )
    else:
        table.add_row("Proxy Environment", "[green]OK[/green]", "No proxy env vars detected")

    # 4. Magpie & Local Proxy checks
    async def _probe_endpoints() -> tuple[ModelDiscoveryResult, ModelDiscoveryResult]:
        magpie_res = await discover_gateway_models(magpie_url)
        proxy_res = await discover_gateway_models(proxy_url, api_key=master_key)
        return magpie_res, proxy_res

    safe_magpie_url = sanitize_url_for_display(magpie_url)
    safe_proxy_url = sanitize_url_for_display(proxy_url)

    magpie_res, proxy_res = asyncio.run(_probe_endpoints())
    if magpie_res.reachable and magpie_res.status_code == 200:
        models_count = len(magpie_res.models)
        table.add_row(
            "Magpie Upstream",
            "[green]OK[/green]",
            f"{safe_magpie_url} ({models_count} models)",
        )
    elif magpie_res.reachable:
        table.add_row(
            "Magpie Upstream",
            "[yellow]WARN[/yellow]",
            f"{safe_magpie_url} returned HTTP {magpie_res.status_code} (auth key may be required)",
        )
    else:
        has_failures = True
        table.add_row(
            "Magpie Upstream",
            "[red]DOWN[/red]",
            f"{safe_magpie_url} unreachable ({magpie_res.error})",
        )

    if proxy_res.reachable and proxy_res.status_code == 200:
        models_count = len(proxy_res.models)
        table.add_row(
            "Local Proxy", "[green]OK[/green]", f"{safe_proxy_url} ({models_count} models)"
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

    # 4. Claude Code ~/.claude/settings.json
    settings_report = inspect_claude_code_settings()
    if settings_report.error:
        has_failures = True
        table.add_row("Claude settings.json", "[red]ACTION NEEDED[/red]", settings_report.error)
    elif settings_report.disables_server_checks:
        has_failures = True
        table.add_row(
            "Claude settings.json",
            "[red]DISABLED[/red]",
            f"CLAUDE_CODE_AUTO_MODE_SERVER={settings_report.server_check_override!r} in "
            f"{settings_report.path} (triggers {BUILTIN_CLASSIFIER_DEPRECATION_DATE} warning). "
            "Run: cam claude-config --fix-settings remove",
        )
    elif settings_report.exists:
        table.add_row(
            "Claude settings.json",
            "[green]OK[/green]",
            f"No server-check disable override in {settings_report.path}",
        )
    else:
        table.add_row(
            "Claude settings.json",
            "[green]OK[/green]",
            f"{settings_report.path} absent (default server-side checks)",
        )

    # 5. Claude Desktop 3P config (read-only)
    desktop_report = inspect_claude_desktop_3p()
    if not desktop_report.exists:
        if desktop_report.parse_errors or desktop_report.managed_server_checks is False:
            has_failures = True
            problems = [*desktop_report.parse_errors]
            if desktop_report.managed_server_checks is False:
                problems.append("MDM plist sets inferenceGatewayAutoModeServerChecks=false")
            table.add_row("Claude Desktop 3P", "[red]ACTION NEEDED[/red]", "; ".join(problems))
        else:
            table.add_row(
                "Claude Desktop 3P",
                "[yellow]ACTION NEEDED[/yellow]",
                f"{desktop_report.config_dir} not found; "
                f"cannot confirm Gateway URL {safe_proxy_url}",
            )
    else:
        issues_3p: list[str] = [*desktop_report.parse_errors]
        url_ok, url_reason = assess_desktop_gateway_url(
            desktop_report.gateway_url,
            expected_proxy_url=proxy_url,
        )
        if not url_ok and url_reason:
            issues_3p.append(url_reason)
        if desktop_report.server_checks_enabled is False:
            issues_3p.append("inferenceGatewayAutoModeServerChecks=false")
        if desktop_report.managed_server_checks is False:
            issues_3p.append("MDM plist sets inferenceGatewayAutoModeServerChecks=false")

        if issues_3p:
            has_failures = True
            table.add_row("Claude Desktop 3P", "[red]ACTION NEEDED[/red]", "; ".join(issues_3p))
        else:
            checks_label = (
                str(desktop_report.server_checks_enabled)
                if desktop_report.server_checks_enabled is not None
                else "enabled (default)"
            )
            detail = f"url={desktop_report.gateway_url}, serverChecks={checks_label}"
            table.add_row("Claude Desktop 3P", "[green]OK[/green]", detail)

    # 6. macOS LaunchAgent
    svc = get_launch_agent_status()
    if svc.installed and svc.loaded:
        table.add_row(
            "LaunchAgent",
            "[green]RUNNING[/green]",
            f"PID={svc.pid} ({svc.plist_path.name})",
        )
    elif svc.installed:
        table.add_row(
            "LaunchAgent",
            "[yellow]INSTALLED[/yellow]",
            f"Not currently loaded ({svc.plist_path})",
        )
    else:
        table.add_row(
            "LaunchAgent",
            "[cyan]INFO[/cyan]",
            "Not installed (run `cam service install` to auto-start)",
        )

    console.print(table)
    if has_failures:
        raise typer.Exit(code=1)


@app.command()
def verify(
    model: Annotated[
        str | None,
        typer.Option("--model", "-m", help="Model name exposed by the proxy."),
    ] = None,
    proxy_url: Annotated[
        str,
        typer.Option("--url", help="Proxy base URL."),
    ] = DEFAULT_PROXY_URL,
    api_key: Annotated[
        str | None,
        typer.Option("--api-key", help="Proxy master_key / Bearer token."),
    ] = None,
    engine: Annotated[
        EngineType | None,
        typer.Option("--engine", "-e", help="Read defaults from litellm or sidecar config."),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Config path to infer api_key/model from."),
    ] = None,
    stream: Annotated[
        bool,
        typer.Option("--stream/--no-stream", help="Test streaming SSE (default) or JSON mode."),
    ] = True,
    both: Annotated[
        bool,
        typer.Option("--both", help="Verify both streaming SSE and non-streaming JSON responses."),
    ] = False,
) -> None:
    """Run a live synthetic /v1/messages probe to verify safeguard_results delivery."""
    chosen_engine, target_cfg = _resolve_engine_and_config(engine, config_path)
    if config_path is not None and not target_cfg.exists():
        err_console.print(f"[red]Config file not found:[/red] {target_cfg}")
        raise typer.Exit(code=1)
    try:
        cfg_key, cfg_model = _extract_proxy_defaults(chosen_engine, target_cfg, strict=True)
    except Exception as exc:
        err_console.print(f"[red]Invalid config {target_cfg}:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    resolved_key = api_key or cfg_key
    resolved_model = model or cfg_model or "my-coding-model"

    modes = [True, False] if both else [stream]
    all_ok = True

    async def _run_all() -> list[SafeguardProbeResult]:
        results: list[SafeguardProbeResult] = []
        for mode in modes:
            results.append(
                await verify_safeguard_roundtrip(
                    proxy_base_url=proxy_url,
                    model=resolved_model,
                    api_key=resolved_key,
                    stream=mode,
                )
            )
        return results

    probe_results = asyncio.run(_run_all())
    for res in probe_results:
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
            host=host,
            port=port,
            allow_missing_litellm_bin=True,
        )
    except Exception as exc:
        err_console.print(f"[red]Invalid LaunchAgent configuration:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    typer.echo(spec.plist_bytes.decode("utf-8"))


@service_app.command("install")
def service_install(
    engine: Annotated[EngineType | None, typer.Option("--engine", "-e")] = None,
    config_path: Annotated[Path | None, typer.Option("--config", "-c")] = None,
    host: Annotated[str, typer.Option("--host")] = DEFAULT_HOST,
    port: Annotated[int, typer.Option("--port")] = DEFAULT_PROXY_PORT,
    no_load: Annotated[
        bool,
        typer.Option("--no-load", help="Write plist only without launchctl."),
    ] = False,
    allow_unverified_runtime: Annotated[
        bool,
        typer.Option(
            "--allow-unverified-runtime",
            help="Install LaunchAgent even when LiteLLM a2a-sdk support cannot be probed.",
        ),
    ] = False,
) -> None:
    """Install and start the macOS LaunchAgent background service."""
    chosen_engine, target = _resolve_engine_and_config(engine, config_path)
    if not target.exists():
        err_console.print(f"[red]Config file not found:[/red] {target}")
        raise typer.Exit(code=1)
    try:
        plist_file = install_launch_agent(
            engine=chosen_engine,
            config_path=target,
            host=host,
            port=port,
            load_now=not no_load,
            allow_unverified_runtime=allow_unverified_runtime,
        )
    except Exception as exc:
        err_console.print(f"[red]Failed to install LaunchAgent:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Installed LaunchAgent:[/green] {plist_file}")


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
