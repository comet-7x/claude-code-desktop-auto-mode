"""Process runner and macOS LaunchAgent service manager."""

from __future__ import annotations

import os
import plistlib
import re
import shutil
import stat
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
    MIN_LITELLM_VERSION_STR,
    RECOMMENDED_LITELLM_VERSION_STR,
)
from claude_auto_mode.probe import assess_litellm_runtime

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


@dataclass(frozen=True, slots=True)
class LaunchAgentOptions:
    """Optional host/port, directory overrides, and install flags for LaunchAgent."""

    host: str = DEFAULT_HOST
    port: int = DEFAULT_PROXY_PORT
    agents_dir: Path = DEFAULT_LAUNCH_AGENTS_DIR
    logs_dir: Path = DEFAULT_LOGS_DIR
    load_now: bool = True
    allow_missing_litellm_bin: bool = False
    allow_unverified_runtime: bool = False


@dataclass(frozen=True, slots=True)
class LaunchAgentSpec:
    """Validated LaunchAgent specification shared by preview and install."""

    engine: EngineType
    config_path: Path
    host: str
    port: int
    loopback_only: bool
    program_arguments: list[str]
    plist_bytes: bytes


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
                f'uv tool install "litellm[proxy,extra-proxy]>={RECOMMENDED_LITELLM_VERSION_STR}"'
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


def prepare_launch_agent_spec(
    engine: EngineType,
    config_path: Path,
    *,
    options: LaunchAgentOptions | None = None,
) -> LaunchAgentSpec:
    """Validate config and build a complete LaunchAgentSpec for install or print-plist."""
    opts = options or LaunchAgentOptions()
    expanded_cfg = config_path.expanduser()
    raw = load_yaml_file(expanded_cfg)
    issues = validate_engine_config(engine, raw, host_override=opts.host, port_override=opts.port)
    errors = [issue for issue in issues if issue.severity == "error"]
    if errors:
        joined = "; ".join(f"{e.code}: {e.message}" for e in errors)
        raise ValueError(f"Invalid config for LaunchAgent: {joined}")

    loopback_only = engine_config_targets_loopback_only(engine, raw)
    litellm_bin: str | None = None
    if engine == "litellm":
        litellm_bin = shutil.which("litellm")
        if litellm_bin is None and opts.allow_missing_litellm_bin:
            litellm_bin = "litellm"

    cmd = resolve_engine_command(
        engine=engine,
        config_path=expanded_cfg,
        host=opts.host,
        port=opts.port,
        litellm_bin=litellm_bin,
    )
    plist_bytes = build_launch_agent_plist(
        program_arguments=cmd,
        logs_dir=opts.logs_dir,
        loopback_only=loopback_only,
    )
    return LaunchAgentSpec(
        engine=engine,
        config_path=expanded_cfg,
        host=opts.host,
        port=opts.port,
        loopback_only=loopback_only,
        program_arguments=cmd,
        plist_bytes=plist_bytes,
    )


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


def _verify_litellm_runtime_for_launch_agent(
    executable: str,
    *,
    allow_unverified_runtime: bool,
) -> None:
    rt = assess_litellm_runtime(executable)
    if not rt.status.meets_minimum:
        raise RuntimeError(
            rt.status.error
            or f"litellm {rt.status.version_text} is below minimum required version "
            f"{MIN_LITELLM_VERSION_STR}."
        )
    if rt.a2a_ok is False:
        raise RuntimeError(
            f"LiteLLM {rt.status.version_text} failed card_resolver check (missing a2a-sdk "
            "from litellm[extra-proxy]). Run: "
            'uv tool install --force "litellm[proxy,extra-proxy]>='
            f'{RECOMMENDED_LITELLM_VERSION_STR}"'
        )
    if rt.a2a_ok is None and not allow_unverified_runtime:
        raise RuntimeError(
            "Unable to confirm litellm a2a-sdk runtime support (non-Python or unreadable "
            f"launcher {executable}). Install via uv/pip or pass "
            "--allow-unverified-runtime to proceed anyway."
        )


def _load_plist_with_rollback(
    plist_file: Path,
    *,
    previous_bytes: bytes | None,
    previous_mode: int,
) -> None:
    domain = _gui_domain()
    _run_launchctl(["bootout", f"{domain}/{LAUNCH_AGENT_LABEL}"])
    proc = _run_launchctl(["bootstrap", domain, str(plist_file)])
    if proc.returncode == 0:
        return

    rollback_note = ""
    if previous_bytes is not None:
        plist_file.write_bytes(previous_bytes)
        plist_file.chmod(previous_mode)
        restore_proc = _run_launchctl(["bootstrap", domain, str(plist_file)])
        if restore_proc.returncode != 0:
            rollback_note = (
                f"; rollback restore of previous LaunchAgent failed "
                f"({restore_proc.returncode}): {restore_proc.stderr.strip()}"
            )
    else:
        plist_file.unlink(missing_ok=True)
    raise RuntimeError(
        f"launchctl bootstrap failed ({proc.returncode}): {proc.stderr.strip()}{rollback_note}"
    )


def install_launch_agent(
    engine: EngineType,
    config_path: Path,
    *,
    options: LaunchAgentOptions | None = None,
) -> Path:
    """Validate config/runtime, write plist atomically, and rollback if launchctl fails."""
    if sys.platform != "darwin":
        raise RuntimeError("macOS LaunchAgent management is only supported on Darwin/macOS.")

    opts = options or LaunchAgentOptions()
    spec = prepare_launch_agent_spec(
        engine=engine,
        config_path=config_path,
        options=LaunchAgentOptions(
            host=opts.host,
            port=opts.port,
            agents_dir=opts.agents_dir,
            logs_dir=opts.logs_dir,
            load_now=opts.load_now,
            allow_missing_litellm_bin=False,
            allow_unverified_runtime=opts.allow_unverified_runtime,
        ),
    )

    if engine == "litellm" and opts.load_now:
        _verify_litellm_runtime_for_launch_agent(
            spec.program_arguments[0],
            allow_unverified_runtime=opts.allow_unverified_runtime,
        )

    expanded_logs = opts.logs_dir.expanduser()
    expanded_logs.mkdir(parents=True, exist_ok=True)

    plist_file = launch_agent_plist_path(agents_dir=opts.agents_dir)
    plist_file.parent.mkdir(parents=True, exist_ok=True)
    previous_bytes: bytes | None = None
    previous_mode = 0o644
    if plist_file.exists():
        previous_bytes = plist_file.read_bytes()
        previous_mode = stat.S_IMODE(plist_file.stat().st_mode)

    plist_file.write_bytes(spec.plist_bytes)
    plist_file.chmod(0o644)

    if opts.load_now:
        _load_plist_with_rollback(
            plist_file,
            previous_bytes=previous_bytes,
            previous_mode=previous_mode,
        )
    return plist_file


_UNLOADED_STDERR_MARKERS = (
    "could not find service",
    "no such process",
    "service not found",
    "not loaded",
)


def uninstall_launch_agent(
    *,
    agents_dir: Path = DEFAULT_LAUNCH_AGENTS_DIR,
) -> bool:
    """Unload and remove the LaunchAgent plist if present."""
    if sys.platform != "darwin":
        raise RuntimeError("macOS LaunchAgent management is only supported on Darwin/macOS.")

    plist_file = launch_agent_plist_path(agents_dir=agents_dir)
    prior_status = get_launch_agent_status(agents_dir=agents_dir)
    proc = _run_launchctl(["bootout", f"{_gui_domain()}/{LAUNCH_AGENT_LABEL}"])
    if proc.returncode != 0:
        err_lower = proc.stderr.lower()
        benign_absent = (not prior_status.loaded and not proc.stderr.strip()) or any(
            marker in err_lower for marker in _UNLOADED_STDERR_MARKERS
        )
        if prior_status.loaded or not benign_absent:
            raise RuntimeError(
                f"launchctl bootout failed ({proc.returncode}): {proc.stderr.strip()}"
            )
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
