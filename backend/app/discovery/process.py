"""Controlled local process execution for optional discovery tools.

Commands are argument lists. Child environments use an explicit minimal
allowlist. Stdout and stderr are read incrementally under strict byte caps,
timed-out/cancelled runs terminate and reap the entire child process group, and
returned output is redacted. Nothing is downloaded. Startup, timeout,
output-limit violation, and normal exits are distinct states.

Note: POSIX ``RLIMIT_FSIZE`` bounds the maximum size of any single regular file
written by a child process; it does not limit pipe output or aggregate disk
usage across multiple files. Pipe output is bounded incrementally here.
"""

from __future__ import annotations

import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.security_testing.secrets import redact_text

# Explicit minimal environment allowlist for optional host tool subprocesses.
# Any unlisted host variable (including AUTHORIZATION, COOKIE, tokens, keys,
# DSNs, or cloud credentials) is never inherited by child processes.
_ALLOWED_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "NO_COLOR",
        "TZ",
        "TERM",
    }
)

MAX_SUBPROCESS_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_TIMEOUT_OUTPUT_BYTES = 16 * 1024
MAX_SUBPROCESS_FILE_BYTES = 64 * 1024 * 1024
_READ_CHUNK_BYTES = 8192
_KILL_GRACE_SECONDS = 0.2


def limit_child_resources() -> None:
    """Apply best-effort POSIX single-file size limit (RLIMIT_FSIZE) to a child.

    RLIMIT_FSIZE bounds the maximum size of each regular file created by the
    child process; it does not bound pipe output or aggregate multi-file disk
    usage.
    """
    try:
        import resource

        resource.setrlimit(
            resource.RLIMIT_FSIZE, (MAX_SUBPROCESS_FILE_BYTES, MAX_SUBPROCESS_FILE_BYTES)
        )
    except (ImportError, OSError, ValueError):
        return


@dataclass(frozen=True)
class BoundedProcessResult:
    """Outcome of a bounded, process-group-isolated subprocess invocation."""

    started: bool
    timed_out: bool
    output_limit_exceeded: bool
    return_code: int | None
    stdout: str
    stderr: str


@dataclass(frozen=True)
class ProcessResult:
    """What actually happened when BugForge tried to run a local executable.

    ``available`` means the bare command name resolved on PATH.
    ``started`` means the operating system spawned the process.
    A missing binary, a spawn error, a timeout, and a non-zero exit are different.
    """

    started: bool
    timed_out: bool
    return_code: int | None
    stdout: str
    stderr: str
    available: bool


def minimal_child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Construct a minimal child environment strictly from an explicit allowlist."""
    env: dict[str, str] = {}
    for key in _ALLOWED_ENV_KEYS:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    env.setdefault("PATH", "/usr/bin:/bin")
    env["NO_COLOR"] = "1"
    if extra:
        env.update(extra)
    return env


def _env() -> dict[str, str]:
    return minimal_child_env()


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate and reap the child's entire process group (SIGTERM -> SIGKILL)."""
    pid = proc.pid
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=_KILL_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    else:
        # Even if the session leader exited promptly, ensure any surviving
        # descendants in the same process group receive SIGKILL.
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _decode_capped(chunks: list[bytes], limit: int) -> str:
    data = b"".join(chunks)
    if len(data) > limit:
        data = data[:limit]
    return data.decode("utf-8", "replace")


_EVM_LOG_HEX_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_EVM_LOG_HEX_KEYS = frozenset({"address", "topics", "data"})


def _parse_json_object(stdout: str) -> dict[str, Any] | None:
    """Parse the first JSON object from structured tool stdout, or return None."""
    start = stdout.find("{")
    if start < 0:
        return None
    try:
        value = json.loads(stdout[start:])
    except ValueError:
        for line in stdout.splitlines():
            stripped = line.strip()
            if stripped.startswith("{"):
                try:
                    value = json.loads(stripped)
                except ValueError:
                    continue
                break
        else:
            return None
    return value if isinstance(value, dict) else None


def _sanitize_structured_json(
    value: Any,
    *,
    in_logs_entry: bool = False,
    preserve_hex: bool = False,
) -> Any:
    """Redact all credential patterns in parsed JSON while preserving EVM log hex.

    Only pure ``0x``-prefixed hex strings strictly inside ``logs[].address``,
    ``logs[].topics[*]``, and ``logs[].data`` are exempted from the
    high-entropy hex redactor so ABI/event decoding remains intact. Every other
    string (including failure reasons, traces, decoded logs, and non-hex log
    values) passes through ``redact_text``.
    """
    if isinstance(value, str):
        if preserve_hex and _EVM_LOG_HEX_RE.fullmatch(value):
            return value
        return redact_text(value)
    if isinstance(value, list):
        return [
            _sanitize_structured_json(
                item,
                in_logs_entry=in_logs_entry and isinstance(item, dict),
                preserve_hex=preserve_hex and isinstance(item, str),
            )
            for item in value
        ]
    if isinstance(value, dict):
        cleaned: dict[Any, Any] = {}
        for key, item in value.items():
            clean_key = redact_text(key) if isinstance(key, str) else key
            if key == "logs" and isinstance(item, list):
                cleaned[clean_key] = _sanitize_structured_json(item, in_logs_entry=True)
            elif in_logs_entry and key in _EVM_LOG_HEX_KEYS:
                cleaned[clean_key] = _sanitize_structured_json(item, preserve_hex=True)
            else:
                cleaned[clean_key] = _sanitize_structured_json(item)
        return cleaned
    return value


def _run_bounded_subprocess_raw(
    argv: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 30.0,
    stdin: str = "",
    env: dict[str, str] | None = None,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
    max_timeout_output_bytes: int = MAX_TIMEOUT_OUTPUT_BYTES,
) -> tuple[BoundedProcessResult, str]:
    """Run a bounded subprocess and return ``(redacted_result, completed_raw_stdout)``.

    ``completed_raw_stdout`` is populated only on a normal, non-timed-out,
    within-budget exit so callers that parse structured JSON never bypass
    timeout, size, or redaction controls on returned results.
    """
    if timeout <= 0:
        timeout = 0.01
    child_env = minimal_child_env() if env is None else dict(env)
    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=child_env,
            start_new_session=True,
            preexec_fn=limit_child_resources,
        )
    except OSError as exc:
        return (
            BoundedProcessResult(
                started=False,
                timed_out=False,
                output_limit_exceeded=False,
                return_code=None,
                stdout="",
                stderr=redact_text(str(exc)),
            ),
            "",
        )

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    timed_out = False
    limit_exceeded = False
    selector = selectors.DefaultSelector()
    deadline = time.monotonic() + timeout
    stdin_view = memoryview(stdin.encode("utf-8", "replace")) if stdin else memoryview(b"")
    stdin_offset = 0

    def _close_stdin() -> None:
        if proc.stdin is None:
            return
        try:
            selector.unregister(proc.stdin)
        except (KeyError, ValueError, OSError):
            pass
        try:
            proc.stdin.close()
        except OSError:
            pass

    try:
        if proc.stdin is not None:
            if len(stdin_view) > 0:
                os.set_blocking(proc.stdin.fileno(), False)
                selector.register(proc.stdin, selectors.EVENT_WRITE, data="stdin")
            else:
                _close_stdin()

        for stream_name, pipe in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            if pipe is not None:
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, data=stream_name)

        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = selector.select(timeout=min(remaining, 0.1))
            for key, _mask in events:
                stream_name = str(key.data)
                fd = key.fileobj.fileno()  # type: ignore[union-attr]
                if stream_name == "stdin":
                    try:
                        written = os.write(
                            fd, stdin_view[stdin_offset : stdin_offset + _READ_CHUNK_BYTES]
                        )
                    except BlockingIOError:
                        continue
                    except (BrokenPipeError, OSError):
                        _close_stdin()
                        continue
                    stdin_offset += written
                    if stdin_offset >= len(stdin_view):
                        _close_stdin()
                    continue
                try:
                    chunk = os.read(fd, _READ_CHUNK_BYTES)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if stream_name == "stdout":
                    stdout_len += len(chunk)
                    if stdout_len > max_output_bytes:
                        limit_exceeded = True
                        break
                    stdout_chunks.append(chunk)
                else:
                    stderr_len += len(chunk)
                    if stderr_len > max_output_bytes:
                        limit_exceeded = True
                        break
                    stderr_chunks.append(chunk)
            if limit_exceeded:
                break

        if timed_out or limit_exceeded:
            _terminate_process_group(proc)
        else:
            remaining = max(0.01, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process_group(proc)
    except BaseException:
        _terminate_process_group(proc)
        raise
    finally:
        try:
            selector.close()
        except OSError:
            pass
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        if proc.poll() is None:
            _terminate_process_group(proc)

    if limit_exceeded:
        return (
            BoundedProcessResult(
                started=True,
                timed_out=False,
                output_limit_exceeded=True,
                return_code=None,
                stdout="",
                stderr="subprocess output exceeded the captured output limit",
            ),
            "",
        )
    if timed_out:
        cap = min(max_output_bytes, max_timeout_output_bytes)
        out_text = redact_text(_decode_capped(stdout_chunks, cap))
        err_text = redact_text(_decode_capped(stderr_chunks, cap) or "timed out")
        return (
            BoundedProcessResult(
                started=True,
                timed_out=True,
                output_limit_exceeded=False,
                return_code=None,
                stdout=out_text,
                stderr=err_text,
            ),
            "",
        )
    raw_stdout = _decode_capped(stdout_chunks, max_output_bytes)
    raw_stderr = _decode_capped(stderr_chunks, max_output_bytes)
    return (
        BoundedProcessResult(
            started=True,
            timed_out=False,
            output_limit_exceeded=False,
            return_code=proc.returncode,
            stdout=redact_text(raw_stdout),
            stderr=redact_text(raw_stderr),
        ),
        raw_stdout,
    )


def run_bounded_subprocess(
    argv: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 30.0,
    stdin: str = "",
    env: dict[str, str] | None = None,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
    max_timeout_output_bytes: int = MAX_TIMEOUT_OUTPUT_BYTES,
) -> BoundedProcessResult:
    """Spawn a subprocess in its own session with incremental bounded pipe capture.

    - Reads stdout and stderr incrementally; kills the process group immediately
      if either stream exceeds ``max_output_bytes``.
    - Kills and reaps the entire process group on timeout or cancellation
      (``KeyboardInterrupt`` / unexpected exceptions).
    - Caps returned partial output on timeout to ``max_timeout_output_bytes``.
    - Always redacts returned ``stdout`` and ``stderr``.
    """
    result, _raw_stdout = _run_bounded_subprocess_raw(
        argv,
        cwd=cwd,
        timeout=timeout,
        stdin=stdin,
        env=env,
        max_output_bytes=max_output_bytes,
        max_timeout_output_bytes=max_timeout_output_bytes,
    )
    return result


def run_bounded_json_subprocess(
    argv: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 30.0,
    stdin: str = "",
    env: dict[str, str] | None = None,
    max_output_bytes: int = MAX_SUBPROCESS_OUTPUT_BYTES,
    max_timeout_output_bytes: int = MAX_TIMEOUT_OUTPUT_BYTES,
) -> tuple[BoundedProcessResult, dict[str, Any] | None]:
    """Run a bounded subprocess whose stdout carries a structured JSON document.

    Returned ``BoundedProcessResult.stdout`` and ``stderr`` are always fully
    redacted. The parsed JSON document is sanitized with ``redact_text`` across
    all string fields except pure ``0x`` hex values inside ``logs[].address``,
    ``logs[].topics[*]``, and ``logs[].data`` needed for EVM event decoding.
    """
    result, raw_stdout = _run_bounded_subprocess_raw(
        argv,
        cwd=cwd,
        timeout=timeout,
        stdin=stdin,
        env=env,
        max_output_bytes=max_output_bytes,
        max_timeout_output_bytes=max_timeout_output_bytes,
    )
    if not raw_stdout or not result.started or result.timed_out or result.output_limit_exceeded:
        return result, None
    parsed = _parse_json_object(raw_stdout)
    if parsed is None:
        return result, None
    sanitized = _sanitize_structured_json(parsed)
    return result, sanitized if isinstance(sanitized, dict) else None


def tool_path(name: str) -> str | None:
    return shutil.which(name)


def tool_version(name: str, args: tuple[str, ...] = ("--version",)) -> str:
    path = tool_path(name)
    if path is None:
        return ""
    res = run_bounded_subprocess(
        [path, *args],
        timeout=5.0,
        env=_env(),
        max_output_bytes=64 * 1024,
    )
    if not res.started or res.timed_out or res.output_limit_exceeded:
        return ""
    text = (res.stdout or res.stderr).strip().splitlines()
    return text[0][:120] if text else ""


def run_command(
    argv: list[str],
    *,
    cwd: Path,
    timeout: float = 30,
    stdin: str = "",
    env: dict[str, str] | None = None,
) -> ProcessResult:
    if not argv or "/" in argv[0] or argv[0].startswith("."):
        name = argv[0] if argv else "command"
        return ProcessResult(
            started=False,
            timed_out=False,
            return_code=None,
            stdout="",
            stderr=f"refusing path-qualified command {name}",
            available=False,
        )
    executable = tool_path(argv[0])
    if executable is None:
        return ProcessResult(
            started=False,
            timed_out=False,
            return_code=None,
            stdout="",
            stderr=f"{argv[0]} is not installed",
            available=False,
        )
    res = run_bounded_subprocess(
        [executable, *argv[1:]],
        cwd=cwd,
        timeout=timeout,
        stdin=stdin,
        env=_env() if env is None else env,
        max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
    )
    return ProcessResult(
        started=res.started,
        timed_out=res.timed_out,
        return_code=res.return_code,
        stdout=res.stdout,
        stderr=res.stderr,
        available=True,
    )
