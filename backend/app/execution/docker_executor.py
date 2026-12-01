"""
Docker-backed test executor.

Runs test commands inside disposable, resource-limited containers.
Secrets from the BugForge host environment are NEVER forwarded into containers.

Security model:
  - Network disabled by default (--network none)
  - Read-only root filesystem; only /tmp and the output directory are writable
  - All Linux capabilities dropped
  - No new privileges flag set
  - Repository source is mounted read-only
  - Only explicitly listed environment variables are passed

Limitations (document honestly):
  - Does not use seccomp / AppArmor profiles beyond Docker's defaults
  - The host Docker daemon socket is not mounted so containers cannot spawn sibling containers
  - Resource limits (CPU/memory) are best-effort on non-cgroups-v2 hosts
"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import shlex
import subprocess
import time
from pathlib import Path
from uuid import uuid4

from app.execution.artifacts import collect_output_artifacts as collect_output_artifacts
from app.execution.base import (
    OUTPUT_CONTAINER_PATH,
    ExecutionConfig,
    ExecutionResult,
    TestExecutor,
)

logger = logging.getLogger(__name__)

DEFAULT_PYTHON_IMAGE = "python:3.12-slim"


def local_image_present(image: str) -> bool:
    """True when Docker already has this image. This does not pull and does not run a target."""
    cleaned = image.strip()
    if not cleaned or any(mark in cleaned for mark in ("\n", "\x00", ";")):
        return False
    try:
        completed = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", cleaned],
            check=False,
            capture_output=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0 and bool(completed.stdout.strip())


_MAX_STREAM_BYTES = 2 * 1024 * 1024


async def _capture(stream: asyncio.StreamReader) -> tuple[bytes, bool]:
    data = bytearray()
    truncated = False
    while chunk := await stream.read(65_536):
        space = _MAX_STREAM_BYTES - len(data)
        truncated |= len(chunk) > space
        data.extend(chunk[:space])
    return bytes(data), truncated


async def _kill_cli(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    await proc.communicate()


async def _remove_container(name: str) -> bool:
    cleanup = await asyncio.create_subprocess_exec(
        "docker",
        "rm",
        "--force",
        name,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        _, error = await asyncio.wait_for(cleanup.communicate(), timeout=5)
    except TimeoutError:
        await _kill_cli(cleanup)
        return False
    return cleanup.returncode == 0 or b"No such container" in error


class DockerTestExecutor(TestExecutor):
    """Executes commands inside short-lived Docker containers."""

    def __init__(self, image: str = DEFAULT_PYTHON_IMAGE) -> None:
        self._image = image

    # ------------------------------------------------------------------
    # TestExecutor interface
    # ------------------------------------------------------------------

    def get_artifact_write_path(self, config: ExecutionConfig, filename: str) -> str:
        """Return the container-side path the command should write artifacts to."""
        return f"{OUTPUT_CONTAINER_PATH}/{filename}"

    async def is_available(self) -> bool:
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker",
                "info",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except (TimeoutError, asyncio.CancelledError):
                await _kill_cli(proc)
                raise
            return proc.returncode == 0
        except (OSError, TimeoutError):
            return False

    async def execute(self, config: ExecutionConfig) -> ExecutionResult:
        name = f"bugforge-{uuid4().hex}"
        start = time.monotonic()
        try:
            docker_args = self._build_docker_args(config, name)
            proc = await asyncio.create_subprocess_exec(
                *docker_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            assert proc.stdout is not None and proc.stderr is not None
            try:
                async with asyncio.timeout(config.timeout_seconds):
                    (stdout, stdout_full), (stderr, stderr_full) = await asyncio.gather(
                        _capture(proc.stdout), _capture(proc.stderr)
                    )
                    await proc.wait()
            except (TimeoutError, asyncio.CancelledError):
                await _kill_cli(proc)
                if not await _remove_container(name):
                    logger.error("Docker cleanup could not confirm removal of %s", name)
                raise
            if stdout_full or stderr_full:
                raise ValueError("Sandbox process exceeded the captured output limit")
            artifacts = collect_output_artifacts(config.output_dir) if config.output_dir else {}
        except TimeoutError:
            return ExecutionResult(
                -1, "", "Execution timed out", time.monotonic() - start, timed_out=True
            )
        except (OSError, ValueError) as exc:
            return ExecutionResult(
                -1, "", str(exc), time.monotonic() - start, error_message=str(exc)
            )

        return ExecutionResult(
            exit_code=proc.returncode if proc.returncode is not None else -1,
            stdout=stdout.decode("utf-8", errors="replace"),
            stderr=stderr.decode("utf-8", errors="replace"),
            duration_seconds=time.monotonic() - start,
            artifact_contents=artifacts,
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_docker_args(self, config: ExecutionConfig, name: str) -> list[str]:
        image = self._image.strip()
        if not image or any(ch in image for ch in ("\x00", "\n", "\r", " ", "\t")):
            raise ValueError(
                "Sandbox image name must be non-empty without whitespace or control chars"
            )
        if not config.command or any("\x00" in part for part in config.command):
            raise ValueError("Sandbox command must be a non-empty argument list without NUL bytes")
        if (
            isinstance(config.timeout_seconds, bool)
            or isinstance(config.memory_limit_mb, bool)
            or isinstance(config.cpu_limit, bool)
            or not math.isfinite(config.timeout_seconds)
            or config.timeout_seconds <= 0
            or config.memory_limit_mb <= 0
            or not 0 < config.cpu_limit < float("inf")
        ):
            raise ValueError("Sandbox timeout, memory and CPU limits must be positive")
        mount_paths = [config.working_directory, *config.read_only_volumes]
        if config.output_dir:
            mount_paths.append(config.output_dir)
        for raw in mount_paths:
            path = Path(raw)
            if (
                not path.is_absolute()
                or ":" in raw
                or any(ch in raw for ch in ("\x00", "\n", "\r"))
                or path.is_symlink()
                or not path.is_dir()
            ):
                raise ValueError(
                    "Sandbox mounts require existing absolute directories without symlinks or colons"
                )
        for container_path in config.read_only_volumes.values():
            target = Path(container_path)
            if (
                not container_path
                or not target.is_absolute()
                or ":" in container_path
                or ".." in target.parts
                or any(ch in container_path for ch in ("\x00", "\n", "\r"))
            ):
                raise ValueError(
                    "Sandbox container mount targets must be clean absolute paths without colons"
                )
        for key, value in config.environment.items():
            if (
                not key
                or "=" in key
                or any(ch in key for ch in ("\x00", "\n", "\r"))
                or "\x00" in value
            ):
                raise ValueError("Sandbox environment variable names and values must be valid")
        if config.allow_network:
            from app.core.config import get_settings

            current_settings = get_settings()
            if not (
                current_settings.safety_allow_sandbox_network
                or current_settings.security_agent_fork_enabled
            ):
                raise ValueError("Sandbox network access is disabled by policy")
        args = [
            "docker",
            "run",
            "--rm",
            "--name",
            name,
            "--pull=never",
            "--pids-limit",
            "128",
            "--log-driver",
            "none",
            "--network",
            "none" if not config.allow_network else "bridge",
            "--memory",
            f"{config.memory_limit_mb}m",
            "--cpus",
            str(config.cpu_limit),
            "--stop-timeout",
            str(int(math.ceil(config.timeout_seconds))),
            "--read-only",
            "--tmpfs",
            "/tmp:rw,size=128m",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
        ]
        # Match the non-root host UID:GID so owner-only (0700) temporary
        # input/output bind mounts remain accessible under --cap-drop ALL
        # on Linux without broadening host directory permissions or running
        # as root inside images that omit a USER directive.
        if hasattr(os, "getuid") and hasattr(os, "getgid"):
            uid, gid = os.getuid(), os.getgid()
            if uid != 0:
                args += ["--user", f"{uid}:{gid}"]
        args += [
            "-w",
            config.working_directory,
            # Working directory (test files) — read-only inside container
            "-v",
            f"{config.working_directory}:{config.working_directory}:ro",
        ]

        # Mount any additional read-only volumes (e.g. the analyzed repository)
        for host_path, container_path in config.read_only_volumes.items():
            args += ["-v", f"{host_path}:{container_path}:ro"]

        # Mount output_dir for artifact capture (read-write)
        if config.output_dir:
            args += ["-v", f"{config.output_dir}:{OUTPUT_CONTAINER_PATH}:rw"]

        # Only forward explicitly whitelisted environment variables
        for key, value in config.environment.items():
            args += ["-e", f"{key}={value}"]

        args.extend(["--", image])
        args += ["sh", "-c", shlex.join(config.command)]
        return args
