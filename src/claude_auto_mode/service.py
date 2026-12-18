"""Process runner and macOS LaunchAgent service manager."""

from __future__ import annotations

import os
import plistlib
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from claude_auto_mode.config import (
    LOOPBACK_NO_PROXY,
    PROXY_ENV_VARS,
    EngineType,
    engine_config_targets_loopback_only,
    load_yaml_file,
    validate_engine_config,
)
from claude_auto_mode.constants import (
    DEFAULT_HOST,
    DEFAULT_LAUNCH_AGENTS_DIR,
    DEFAULT_LOGS_DIR,
    DEFAULT_PROXY_PORT,
    LAUNCH_AGENT_LABEL,
)

_SECRET_PATTERNS = [
    re.compile(r"(Bearer\s+)[^\s\"']+", re.IGNORECASE),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(x-api-key[\"':=\s]+)[^\s\"',}]+", re.IGNORECASE),
]


@dataclass(frozen=True, slots=True)
class LaunchAgentStatus:
    """Current installation and runtime state of the macOS LaunchAgent."""

    plist_path: Path
    installed: bool
    loaded: bool
    pid: int | None
    stdout_log: Path
    stderr_log: Path
    raw_status: str | None = None


def resolve_engine_command(
    *,
    engine: EngineType,
    config_path: Path,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PROXY_PORT,
    litellm_bin: str | None = None,
) -> list[str]:
    """Build the argv list used to start either LiteLLM Proxy or the Sidecar server."""
    expanded_cfg = str(config_path.expanduser())
    if engine == "litellm":
        executable = litellm_bin or shutil.which("litellm")
        if executable is None:
            raise FileNotFoundError(
                "Could not find 'litellm' on PATH. Install it with: "
                'uv tool install "litellm[proxy]>=1.108.0"'
            )
        return [
            executable,
            "--config",
            expanded_cfg,
            "--host",
            host,
            "--port",
            str(port),
        ]

    # Built-in pure-Python Safeguard Sidecar
    return [
        sys.executable,
        "-m",
        "claude_auto_mode",
        "serve-sidecar",
        "--config",
        expanded_cfg,
        "--host",
        host,
        "--port",
        str(port),
    ]


def build_launch_agent_plist(
    *,
    program_arguments: list[str],
    label: str = LAUNCH_AGENT_LABEL,
    logs_dir: Path = DEFAULT_LOGS_DIR,
    loopback_only: bool = True,
    extra_env: dict[str, str] | None = None,
) -> bytes:
    """Render a macOS launchd plist XML payload."""
    expanded_logs = logs_dir.expanduser()
    stdout_path = expanded_logs / "proxy.stdout.log"
    stderr_path = expanded_logs / "proxy.stderr.log"

    path_env = os.environ.get(
        "PATH",
        "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
    )
    env_vars: dict[str, str] = {
        "PATH": path_env,
        "NO_PROXY": LOOPBACK_NO_PROXY,
        "no_proxy": LOOPBACK_NO_PROXY,
    }
    if loopback_only:
        for var in PROXY_ENV_VARS:
            env_vars[var] = ""
    if extra_env:
        env_vars.update(extra_env)

    plist_obj: dict[str, Any] = {
        "Label": label,
        "ProgramArguments": program_arguments,
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": str(stdout_path),
        "StandardErrorPath": str(stderr_path),
        "EnvironmentVariables": env_vars,
    }
    return plistlib.dumps(plist_obj, fmt=plistlib.FMT_XML, sort_keys=True)


def launch_agent_plist_path(
    *,
    agents_dir: Path = DEFAULT_LAUNCH_AGENTS_DIR,
    label: str = LAUNCH_AGENT_LABEL,
) -> Path:
    """Return the LaunchAgent plist file path."""
    return agents_dir.expanduser() / f"{label}.plist"


def _gui_domain() -> str:
    return f"gui/{os.getuid()}"


def _run_launchctl(args: list[str]) -> subprocess.CompletedProcess[str]:
    launchctl_bin = shutil.which("launchctl") or "/bin/launchctl"
    return subprocess.run(  # noqa: S603
        [launchctl_bin, *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def install_launch_agent(
    *,
    engine: EngineType,
    config_path: Path,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PROXY_PORT,
    agents_dir: Path = DEFAULT_LAUNCH_AGENTS_DIR,
    logs_dir: Path = DEFAULT_LOGS_DIR,
    load_now: bool = True,
) -> Path:
    """Validate config, write the LaunchAgent plist, and optionally bootstrap it into launchd."""
    if sys.platform != "darwin":
        raise RuntimeError("macOS LaunchAgent management is only supported on Darwin/macOS.")

    expanded_cfg = config_path.expanduser()
    raw = load_yaml_file(expanded_cfg)
    issues = validate_engine_config(engine, raw, host_override=host, port_override=port)
    errors = [issue for issue in issues if issue.severity == "error"]
    if errors:
        joined = "; ".join(f"{e.code}: {e.message}" for e in errors)
        raise ValueError(f"Refusing to install LaunchAgent with invalid config: {joined}")

    loopback_only = engine_config_targets_loopback_only(engine, raw)
    cmd = resolve_engine_command(engine=engine, config_path=expanded_cfg, host=host, port=port)
    expanded_logs = logs_dir.expanduser()
    expanded_logs.mkdir(parents=True, exist_ok=True)

    plist_bytes = build_launch_agent_plist(
        program_arguments=cmd,
        logs_dir=expanded_logs,
        loopback_only=loopback_only,
    )
    plist_file = launch_agent_plist_path(agents_dir=agents_dir)
    plist_file.parent.mkdir(parents=True, exist_ok=True)
    plist_file.write_bytes(plist_bytes)
    plist_file.chmod(0o644)

    if load_now:
        domain = _gui_domain()
        _run_launchctl(["bootout", f"{domain}/{LAUNCH_AGENT_LABEL}"])
        proc = _run_launchctl(["bootstrap", domain, str(plist_file)])
        if proc.returncode != 0:
            raise RuntimeError(
                f"launchctl bootstrap failed ({proc.returncode}): {proc.stderr.strip()}"
            )
    return plist_file


def uninstall_launch_agent(
    *,
    agents_dir: Path = DEFAULT_LAUNCH_AGENTS_DIR,
) -> bool:
    """Unload and remove the LaunchAgent plist if present."""
    if sys.platform != "darwin":
        raise RuntimeError("macOS LaunchAgent management is only supported on Darwin/macOS.")

    plist_file = launch_agent_plist_path(agents_dir=agents_dir)
    _run_launchctl(["bootout", f"{_gui_domain()}/{LAUNCH_AGENT_LABEL}"])
    if plist_file.exists():
        plist_file.unlink()
        return True
    return False


def get_launch_agent_status(
    *,
    agents_dir: Path = DEFAULT_LAUNCH_AGENTS_DIR,
    logs_dir: Path = DEFAULT_LOGS_DIR,
) -> LaunchAgentStatus:
    """Inspect LaunchAgent plist presence and live launchctl state."""
    plist_file = launch_agent_plist_path(agents_dir=agents_dir)
    expanded_logs = logs_dir.expanduser()
    stdout_log = expanded_logs / "proxy.stdout.log"
    stderr_log = expanded_logs / "proxy.stderr.log"

    if sys.platform != "darwin" or shutil.which("launchctl") is None:
        return LaunchAgentStatus(
            plist_path=plist_file,
            installed=plist_file.exists(),
            loaded=False,
            pid=None,
            stdout_log=stdout_log,
            stderr_log=stderr_log,
            raw_status="launchctl unavailable on this platform",
        )

    proc = _run_launchctl(["print", f"{_gui_domain()}/{LAUNCH_AGENT_LABEL}"])
    loaded = proc.returncode == 0
    pid: int | None = None
    if loaded:
        pid_match = re.search(r"\bpid\s*=\s*(\d+)", proc.stdout)
        if pid_match:
            pid = int(pid_match.group(1))
    return LaunchAgentStatus(
        plist_path=plist_file,
        installed=plist_file.exists(),
        loaded=loaded,
        pid=pid,
        stdout_log=stdout_log,
        stderr_log=stderr_log,
        raw_status=proc.stdout if loaded else proc.stderr.strip(),
    )


def redact_secrets(text: str) -> str:
    """Redact common bearer tokens and API keys from log snippets."""
    redacted = text
    for pattern in _SECRET_PATTERNS:
        if pattern.groups:
            redacted = pattern.sub(r"\1<REDACTED>", redacted)
        else:
            redacted = pattern.sub("<REDACTED>", redacted)
    return redacted


def read_recent_logs(
    *,
    logs_dir: Path = DEFAULT_LOGS_DIR,
    lines: int = 40,
) -> dict[str, list[str]]:
    """Read tail lines from stdout and stderr logs with secrets redacted."""
    expanded = logs_dir.expanduser()
    output: dict[str, list[str]] = {}
    for name in ("proxy.stdout.log", "proxy.stderr.log"):
        file_path = expanded / name
        if not file_path.exists():
            output[name] = []
            continue
        raw_lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        output[name] = [redact_secrets(line) for line in raw_lines[-lines:]]
    return output
