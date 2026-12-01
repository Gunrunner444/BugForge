"""
Local subprocess executor — for development and CI where Docker is unavailable.

WARNING: This executor does NOT sandbox the executed code.
         Only use it with trusted repositories in development environments.
         Never run untrusted repository code on a production BugForge host.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time

from app.execution.artifacts import collect_output_artifacts
from app.execution.base import ExecutionConfig, ExecutionResult, TestExecutor

logger = logging.getLogger(__name__)

_MAX_STREAM_BYTES = 2 * 1024 * 1024

# Only explicit runtime settings cross the trusted-host fixture boundary.
_HOST_RUNTIME = frozenset(
    {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT"}
)


def _safe_env(overrides: dict[str, str]) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key in _HOST_RUNTIME}
    for key in (*_HOST_RUNTIME, "PYTHONPATH"):
        if key in overrides:
            env[key] = overrides[key]
    return env


async def _capture(stream: asyncio.StreamReader) -> tuple[bytes, bool]:
    data = bytearray()
    truncated = False
    while chunk := await stream.read(65_536):
        space = _MAX_STREAM_BYTES - len(data)
        truncated |= len(chunk) > space
        data.extend(chunk[:space])
    return bytes(data), truncated


async def _kill_proc(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    await proc.communicate()


class LocalTestExecutor(TestExecutor):
    """Runs commands directly on the host via asyncio subprocess.

    Only suitable for trusted repositories in development environments.
    Inherits a small set of runtime variables. Explicit injection by trusted code is required.
    """

    async def is_available(self) -> bool:
        return True

    async def execute(self, config: ExecutionConfig) -> ExecutionResult:
        start = time.monotonic()
        if not config.command:
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr="Command must not be empty",
                duration_seconds=time.monotonic() - start,
                error_message="Command must not be empty",
            )
        env = _safe_env(config.environment)

        try:
            proc = await asyncio.create_subprocess_exec(
                *config.command,
                cwd=config.working_directory,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        except (OSError, FileNotFoundError) as exc:
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr=str(exc),
                duration_seconds=time.monotonic() - start,
                error_message=str(exc),
            )

        assert proc.stdout is not None and proc.stderr is not None
        try:
            async with asyncio.timeout(float(config.timeout_seconds)):
                (stdout_bytes, stdout_full), (stderr_bytes, stderr_full) = await asyncio.gather(
                    _capture(proc.stdout), _capture(proc.stderr)
                )
                await proc.wait()
        except TimeoutError:
            await _kill_proc(proc)
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr="Execution timed out",
                duration_seconds=time.monotonic() - start,
                timed_out=True,
            )
        except asyncio.CancelledError:
            await _kill_proc(proc)
            raise

        duration = time.monotonic() - start
        if stdout_full or stderr_full:
            msg = "Sandbox process exceeded the captured output limit"
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr=msg,
                duration_seconds=duration,
                error_message=msg,
            )

        try:
            artifacts = collect_output_artifacts(config.output_dir) if config.output_dir else {}
        except ValueError as exc:
            return ExecutionResult(
                exit_code=-1,
                stdout="",
                stderr=str(exc),
                duration_seconds=duration,
                error_message=str(exc),
            )

        return ExecutionResult(
            exit_code=proc.returncode if proc.returncode is not None else -1,
            stdout=stdout_bytes.decode("utf-8", errors="replace"),
            stderr=stderr_bytes.decode("utf-8", errors="replace"),
            duration_seconds=duration,
            artifact_contents=artifacts,
        )
