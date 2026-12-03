"""Release regressions for the generic sandbox. Live cases use a fixed, inert fixture."""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from app.execution import ExecutionConfig
from app.execution.artifacts import ArtifactLimitExceededError, collect_output_artifacts
from app.execution.docker_executor import DockerTestExecutor, local_image_present


def test_collector_rejects_links_and_oversized_results(tmp_path: Path) -> None:
    out = tmp_path / "output"
    out.mkdir()
    (out / "small").write_text("fixture")
    link = tmp_path / "alias"
    link.symlink_to(out, target_is_directory=True)
    (out / "symlink").symlink_to(out / "small")
    external = tmp_path / "extra"
    external.write_text("unused")
    (out / "hardlink").hardlink_to(external)
    os.mkfifo(out / "pipe")
    assert collect_output_artifacts(str(link)) == {}
    assert collect_output_artifacts(str(out)) == {"small": "fixture"}
    with (out / "big").open("wb") as stream:
        stream.truncate(2 * 1024 * 1024)
    with pytest.raises(ArtifactLimitExceededError):
        collect_output_artifacts(str(out))


@pytest.mark.parametrize("n,size", [(65, 1), (17, 65_536)])
def test_collector_enforces_aggregate_limits(tmp_path: Path, n: int, size: int) -> None:
    for i in range(n):
        (tmp_path / str(i)).write_bytes(b"a" * size)
    with pytest.raises(ArtifactLimitExceededError):
        collect_output_artifacts(str(tmp_path))


@pytest.fixture
def sandbox() -> DockerTestExecutor:
    image = os.environ.get("BUGFORGE_DOCKER_FIXTURE_IMAGE", "python:3.12-slim")
    if not local_image_present(image):
        if os.environ.get("BUGFORGE_REQUIRE_DOCKER_FIXTURE") == "1":
            pytest.fail("Required local Python sandbox image unavailable")
        pytest.skip("Local Docker fixture image unavailable")
    return DockerTestExecutor(image)


@pytest.mark.asyncio
async def test_live_container_confinement(sandbox, tmp_path, monkeypatch):
    source = tmp_path / "source"
    out = tmp_path / "output"
    source.mkdir()
    out.mkdir()
    (source / "value").write_text("seven")
    # Keep host bind mounts strictly owner-only (0700/0600) when running as a non-root host user.
    if hasattr(os, "getuid") and os.getuid() != 0:
        source.chmod(0o700)
        (source / "value").chmod(0o600)
        out.chmod(0o700)
    monkeypatch.setenv("BUGFORGE_PRIVATE_TEST_MARKER", "host-fixture")
    script = """\
import json, os
from pathlib import Path
source = Path.cwd()
output = Path('/bugforge-output')
status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
rows = Path('/proc/net/route').read_text().splitlines()[1:]
observed = {
    'source': (source / 'value').read_text(),
    'source_ro': bool(os.statvfs(source).f_flag & os.ST_RDONLY),
    'root_ro': bool(os.statvfs('/').f_flag & os.ST_RDONLY),
    'non_root': os.getuid() != 0,
    'private_marker': 'BUGFORGE_PRIVATE_TEST_MARKER' in os.environ,
    'fixture_value': os.environ.get('BUGFORGE_PUBLIC_TEST_MARKER'),
    'default_ipv4_route': any(row.split()[1] == '00000000' for row in rows),
    'docker_socket': Path('/var/run/docker.sock').exists(),
    'effective_caps': int(status['CapEff'].strip(), 16),
    'no_new_privs': status['NoNewPrivs'].strip(),
    'pid_limit': Path('/sys/fs/cgroup/pids.max').read_text().strip(),
    'memory_limit': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
    'cpu_limit': Path('/sys/fs/cgroup/cpu.max').read_text().strip().split(),
}
(output / 'runtime.json').write_text(json.dumps(observed))
(output / 'ignored').symlink_to(source / 'value')
"""
    config = ExecutionConfig(
        ["python", "-c", script],
        str(source),
        timeout_seconds=20,
        memory_limit_mb=128,
        cpu_limit=0.5,
        environment={"BUGFORGE_PUBLIC_TEST_MARKER": "allowed"},
        output_dir=str(out),
    )
    result = await sandbox.execute(config)
    assert result.succeeded, result.stderr
    assert list(result.artifact_contents) == ["runtime.json"]
    observed = json.loads(result.artifact_contents["runtime.json"])
    quota, period = map(int, observed.pop("cpu_limit"))
    assert quota / period == 0.5
    assert observed == {
        "source": "seven",
        "source_ro": True,
        "root_ro": True,
        "non_root": True,
        "private_marker": False,
        "fixture_value": "allowed",
        "default_ipv4_route": False,
        "docker_socket": False,
        "effective_caps": 0,
        "no_new_privs": "1",
        "pid_limit": "128",
        "memory_limit": "134217728",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True], ids=["timeout", "cancel"])
async def test_live_interruption_removes_container(sandbox, tmp_path, monkeypatch, cancel):
    token = uuid4()
    monkeypatch.setattr("app.execution.docker_executor.uuid4", lambda: token)
    source = tmp_path / "source"
    out = tmp_path / "output"
    source.mkdir()
    out.mkdir()
    if hasattr(os, "getuid") and os.getuid() != 0:
        source.chmod(0o700)
        out.chmod(0o700)
    started = out / "started"
    command = (
        "import pathlib,time; pathlib.Path('/bugforge-output/started').touch(); time.sleep(10)"
    )
    config = ExecutionConfig(
        ["python", "-c", command], str(source), timeout_seconds=3, output_dir=str(out)
    )
    task = asyncio.create_task(sandbox.execute(config))
    if cancel:
        for _ in range(50):
            if started.is_file() or task.done():
                break
            await asyncio.sleep(0.05)
        assert started.is_file(), "Fixture did not start"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        result = await task
        assert started.is_file() and result.timed_out and not result.succeeded
    listing = subprocess.check_output(
        [
            "docker",
            "ps",
            "-a",
            "--filter",
            f"name=^/bugforge-{token.hex}$",
            "--format",
            "{{.Names}}",
        ],
        text=True,
        timeout=5,
    )
    assert not listing.strip()


@pytest.mark.asyncio
async def test_process_output_budget_fails_closed(sandbox, tmp_path):
    command = "import sys; sys.stdout.write('a' * 2097153)"
    result = await sandbox.execute(ExecutionConfig(["python", "-c", command], str(tmp_path)))
    assert (
        not result.succeeded
        and result.error_message == "Sandbox process exceeded the captured output limit"
    )


@pytest.mark.asyncio
async def test_invalid_mount_does_not_create_host_directory(tmp_path):
    missing = tmp_path / "absent"
    result = await DockerTestExecutor().execute(ExecutionConfig(["true"], str(missing)))
    assert not result.succeeded and not missing.exists()


def test_docker_args_reject_malicious_mounts_env_command_and_image(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    executor = DockerTestExecutor("python:3.12-slim")

    # Malicious container mount target attempting mount option injection or traversal.
    for bad_target in ("/src:rw", "relative/path", "/src/../etc"):
        cfg = ExecutionConfig(["true"], str(src), read_only_volumes={str(src): bad_target})
        with pytest.raises(ValueError, match="mount targets"):
            executor._build_docker_args(cfg, "bugforge-test")

    # Empty command must fail closed rather than executing `sh -c ""` with exit 0.
    with pytest.raises(ValueError, match="non-empty argument list"):
        executor._build_docker_args(ExecutionConfig([], str(src)), "bugforge-test")

    # Malformed environment keys.
    for bad_key in ("", "BAD=KEY", "BAD\nKEY"):
        with pytest.raises(ValueError, match="environment"):
            executor._build_docker_args(
                ExecutionConfig(["true"], str(src), environment={bad_key: "1"}), "bugforge-test"
            )

    # Boolean resource limits must not pass numeric checks.
    with pytest.raises(ValueError, match="positive"):
        executor._build_docker_args(
            ExecutionConfig(["true"], str(src), timeout_seconds=True),  # type: ignore[arg-type]
            "bugforge-test",
        )

    # Invalid image names must be rejected.
    for bad_image in ("", "python:3.12-slim --privileged", "python:3.12\n-slim"):
        with pytest.raises(ValueError, match="image name"):
            DockerTestExecutor(bad_image)._build_docker_args(
                ExecutionConfig(["true"], str(src)), "bugforge-test"
            )


@pytest.mark.asyncio
async def test_local_executor_enforces_artifact_stream_and_cancel_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    from app.execution.local_executor import LocalTestExecutor

    monkeypatch.setenv("SECRET_KEY", "local-host-secret-must-not-leak")
    out = tmp_path / "out"
    out.mkdir()
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("do-not-read")
    (out / "escaped").symlink_to(secret_file)
    (out / "ok.txt").write_text("safe")

    executor = LocalTestExecutor()
    res = await executor.execute(
        ExecutionConfig(
            [sys.executable, "-c", "import os; print('SECRET_KEY' in os.environ)"],
            str(tmp_path),
            output_dir=str(out),
        )
    )
    assert res.succeeded
    assert res.stdout.strip() == "False"
    assert res.artifact_contents == {"ok.txt": "safe"}

    # Stream capture limit fails closed.
    big = await executor.execute(
        ExecutionConfig(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 2097153)"],
            str(tmp_path),
        )
    )
    assert not big.succeeded
    assert big.error_message == "Sandbox process exceeded the captured output limit"

    # Cancellation kills the child process instead of leaking it.
    started = tmp_path / "local-started"
    task = asyncio.create_task(
        executor.execute(
            ExecutionConfig(
                [
                    sys.executable,
                    "-c",
                    f"import pathlib, time; pathlib.Path({str(started)!r}).touch(); time.sleep(10)",
                ],
                str(tmp_path),
                timeout_seconds=10,
            )
        )
    )
    for _ in range(50):
        if started.is_file() or task.done():
            break
        await asyncio.sleep(0.05)
    assert started.is_file()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


def test_direct_subprocess_wrappers_strip_host_secrets_and_harden_forge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.discovery.process import _env as discovery_env
    from app.parsing.solidity_verification import _forge_runner, _minimal_env
    from app.security_testing.process import _sanitized_host_env

    monkeypatch.setenv("AI_API_KEY", "sk-test-secret")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "h1-secret")
    monkeypatch.setenv("BUGFORGE_OPERATOR_TOKEN", "op-secret")
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@localhost/db")
    monkeypatch.setenv("CUSTOM_APP_SECRET", "custom-secret")

    d_env = discovery_env()
    s_env = _sanitized_host_env()
    m_env = _minimal_env("/tmp/test-home")
    for leaked in (
        "AI_API_KEY",
        "HACKERONE_API_TOKEN",
        "BUGFORGE_OPERATOR_TOKEN",
        "DATABASE_URL",
        "CUSTOM_APP_SECRET",
    ):
        assert leaked not in d_env
        assert leaked not in s_env
        assert leaked not in m_env
    assert m_env["FOUNDRY_OFFLINE"] == "true"
    assert m_env["FOUNDRY_FFI"] == "false"

    captured: dict[str, object] = {}

    from app.discovery.process import BoundedProcessResult

    def fake_run(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        captured["env"] = dict(kwargs.get("env") or {})
        captured["toml"] = (Path(kwargs["cwd"]) / "foundry.toml").read_text(encoding="utf-8")
        return BoundedProcessResult(True, False, False, 0, "Suite result: ok", "")

    monkeypatch.setattr(
        "app.parsing.solidity_verification.shutil.which", lambda _: "/usr/bin/forge"
    )
    monkeypatch.setattr("app.discovery.process.run_bounded_subprocess", fake_run)
    # Disabled by default: refuses host execution without invoking subprocess runner.
    code_off, _, err_off = _forge_runner("contract BugforgeReplay {}")
    assert code_off == 127 and "disabled" in err_off and not captured

    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "bounty_stateful_execution", True)
    code, _, _ = _forge_runner("contract BugforgeReplay {}")
    assert code == 0
    assert "--offline" in captured["cmd"]
    assert "ffi = false" in str(captured["toml"])
    assert "offline = true" in str(captured["toml"])
    assert "fs_permissions = []" in str(captured["toml"])
    assert "AI_API_KEY" not in captured["env"]


def test_wp_a_host_execution_defaults_disabled_and_output_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.adapters.discovery.external import (
        EchidnaEngine,
        FoundryEngine,
        HalmosEngine,
        MedusaEngine,
        SlitherEngine,
        WakeEngine,
    )
    from app.adapters.discovery.runtimes import (
        CargoTestEngine,
        GoTestEngine,
        NativeFuzzEngine,
        SanitizerEngine,
    )
    from app.core.config import Settings
    from app.discovery.capabilities import EngineAvailability
    from app.discovery.engine import AnalysisRequest
    from app.discovery.process import MAX_SUBPROCESS_OUTPUT_BYTES, run_command
    from app.parsing.solidity_verification import _solc_runner

    # Secure defaults must disable all host subprocess execution paths.
    fresh = Settings(_env_file=None)
    assert fresh.solidity_host_compiler is False
    assert fresh.bounty_stateful_execution is False
    assert fresh.allow_host_discovery_tools is False

    # Even if every binary is on PATH, host discovery/runtime engines refuse execution by default.
    monkeypatch.setattr("app.adapters.discovery.external.tool_path", lambda _name: "/usr/bin/true")
    monkeypatch.setattr("app.adapters.discovery.runtimes.tool_path", lambda _name: "/usr/bin/true")
    for engine in (
        SlitherEngine(),
        FoundryEngine(),
        EchidnaEngine(),
        MedusaEngine(),
        HalmosEngine(),
        WakeEngine(),
        GoTestEngine(),
        CargoTestEngine(),
        NativeFuzzEngine(),
        SanitizerEngine(),
    ):
        assert engine.availability() is EngineAvailability.UNAVAILABLE, engine.engine_id

    # _solc_runner fails closed by default even when solc exists on PATH.
    monkeypatch.setattr("app.parsing.solidity_verification.shutil.which", lambda _: "/usr/bin/solc")
    code, _, err = _solc_runner("contract C {}")
    assert code == 127 and "disabled" in err

    # DockerTestExecutor rejects allow_network=True unless explicitly enabled by server settings.
    src = tmp_path / "src"
    src.mkdir()
    with pytest.raises(ValueError, match="network access is disabled"):
        DockerTestExecutor("python:3.12-slim")._build_docker_args(
            ExecutionConfig(["true"], str(src), allow_network=True), "bugforge-net-deny"
        )

    # discovery.process.run_command enforces incremental bounded output on a real subprocess.
    monkeypatch.setattr("app.discovery.process.tool_path", lambda _name: sys.executable)
    overflow = run_command(
        [
            "python3",
            "-c",
            f"import sys; sys.stdout.write('x' * ({MAX_SUBPROCESS_OUTPUT_BYTES} + 4096))",
        ],
        cwd=tmp_path,
        timeout=5.0,
    )
    assert overflow.started is True
    assert overflow.return_code is None
    assert overflow.stdout == ""
    assert "output limit" in overflow.stderr

    # Passive AnalysisRequest on a disabled FoundryEngine returns UNAVAILABLE without spawning.
    res = FoundryEngine().start_campaign(AnalysisRequest(tmp_path, "solidity", target="Vault"))
    assert not res.executed and res.status.value == "unavailable"


def test_r11_03_bounded_subprocess_env_allowlist_timeout_descendant_cleanup_and_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R11-03: verify allowlisted child env, incremental cap, bounded timeout, and pgid reaping."""
    import json
    import time

    from app.discovery.process import (
        MAX_TIMEOUT_OUTPUT_BYTES,
        minimal_child_env,
        run_bounded_subprocess,
    )

    # 1. Explicit child environment allowlist strips AUTHORIZATION, COOKIE, and arbitrary vars.
    monkeypatch.setenv("AUTHORIZATION", "Bearer super-secret-marker")
    monkeypatch.setenv("COOKIE", "session=secret-cookie")
    monkeypatch.setenv("CUSTOM_UNLISTED_SECRET", "must-not-leak")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "aws-secret")
    child_env = minimal_child_env()
    for forbidden in ("AUTHORIZATION", "COOKIE", "CUSTOM_UNLISTED_SECRET", "AWS_SESSION_TOKEN"):
        assert forbidden not in child_env

    env_res = run_bounded_subprocess(
        [sys.executable, "-c", "import json, os; print(json.dumps(sorted(os.environ.keys())))"],
        cwd=tmp_path,
        timeout=5.0,
    )
    assert env_res.started is True and env_res.return_code == 0
    seen_keys = set(json.loads(env_res.stdout))
    assert "AUTHORIZATION" not in seen_keys
    assert "COOKIE" not in seen_keys
    assert "CUSTOM_UNLISTED_SECRET" not in seen_keys
    assert "PATH" in seen_keys and "NO_COLOR" in seen_keys

    # 2. Incremental output cap terminates runaway writer before buffering gigabytes.
    cap_res = run_bounded_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.write('A' * 100000); sys.stdout.flush()"],
        cwd=tmp_path,
        timeout=5.0,
        max_output_bytes=4096,
    )
    assert cap_res.started is True
    assert cap_res.output_limit_exceeded is True
    assert cap_res.return_code is None
    assert cap_res.stdout == ""

    # 3. Timeout caps partial output AND kills + reaps spawned descendant process in the same pgid.
    pid_file = tmp_path / "descendant.pid"
    script = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "sys.stdout.write('B' * 32768); sys.stdout.flush(); "
        "time.sleep(60)"
    )
    timeout_res = run_bounded_subprocess(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        timeout=0.5,
        max_timeout_output_bytes=2048,
    )
    assert timeout_res.started is True
    assert timeout_res.timed_out is True
    assert timeout_res.return_code is None
    assert len(timeout_res.stdout.encode("utf-8")) <= min(2048, MAX_TIMEOUT_OUTPUT_BYTES)
    assert pid_file.exists()
    descendant_pid = int(pid_file.read_text().strip())
    # Give the OS a brief moment to finalize reaping after SIGKILL.
    for _ in range(20):
        try:
            os.kill(descendant_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    with pytest.raises(ProcessLookupError):
        os.kill(descendant_pid, 0)

    # 4. Cancellation (KeyboardInterrupt) kills and reaps the child process group cleanly.
    cancel_pid_file = tmp_path / "cancel_descendant.pid"
    cancel_script = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"open({str(cancel_pid_file)!r}, 'w').write(str(p.pid)); "
        "sys.stdout.write('ready\\n'); sys.stdout.flush(); "
        "time.sleep(60)"
    )
    import selectors

    orig_select = selectors.DefaultSelector.select
    seen_ready = {"done": False}

    def interrupting_select(self, timeout=None):
        events = orig_select(self, timeout)
        if cancel_pid_file.exists() and not seen_ready["done"]:
            seen_ready["done"] = True
            raise KeyboardInterrupt("simulated operator cancel")
        return events

    monkeypatch.setattr(selectors.DefaultSelector, "select", interrupting_select)
    with pytest.raises(KeyboardInterrupt):
        run_bounded_subprocess([sys.executable, "-c", cancel_script], cwd=tmp_path, timeout=5.0)
    monkeypatch.undo()
    assert cancel_pid_file.exists()
    cancel_pid = int(cancel_pid_file.read_text().strip())
    for _ in range(20):
        try:
            os.kill(cancel_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    with pytest.raises(ProcessLookupError):
        os.kill(cancel_pid, 0)


def test_executor_factory_and_property_engine_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.discovery.bounty import engine_adapters as ea
    from app.execution import ExecutorFactory

    with pytest.raises(RuntimeError, match="Docker is required"):
        ExecutorFactory.create(prefer_docker=False)

    monkeypatch.setattr("app.execution.shutil.which", lambda _: None)
    with pytest.raises(RuntimeError, match="Docker is required"):
        ExecutorFactory.create(prefer_docker=True)

    monkeypatch.setattr(ea, "execution_enabled", lambda: False)
    monkeypatch.setattr(ea, "engine_harness_source", lambda _h, _s: "contract Dummy {}")
    monkeypatch.setattr(
        ea.subprocess,
        "run",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("host binary must not run")),
    )
    engine = ea.PropertyEngine("echidna")
    res = engine.run(None, None, {"A.sol": "contract A {}"})  # type: ignore[arg-type]
    assert res.outcome.value == "unavailable"
    assert "disabled" in res.reason


def test_docker_args_propagate_non_root_host_uid_and_keep_confinement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    out = tmp_path / "out"
    src.mkdir()
    out.mkdir()
    executor = DockerTestExecutor("python:3.12-slim")
    cfg = ExecutionConfig(["true"], str(src), output_dir=str(out))

    monkeypatch.setattr("app.execution.docker_executor.os.getuid", lambda: 1001)
    monkeypatch.setattr("app.execution.docker_executor.os.getgid", lambda: 127)
    args = executor._build_docker_args(cfg, "bugforge-uid-test")
    assert args[args.index("--user") + 1] == "1001:127"
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert "--read-only" in args
    assert "no-new-privileges" in args
    assert args[args.index("--network") + 1] == "none"
    assert "--privileged" not in args

    monkeypatch.setattr("app.execution.docker_executor.os.getuid", lambda: 0)
    root_args = executor._build_docker_args(cfg, "bugforge-root-test")
    assert "--user" not in root_args


def test_structured_json_subprocess_preserves_evm_logs_and_redacts_credentials(
    tmp_path: Path,
) -> None:
    import inspect

    from app.discovery.bounty import stateful
    from app.discovery.process import run_bounded_json_subprocess, run_bounded_subprocess

    # General subprocess helper must not expose a redaction opt-out parameter.
    assert "redact_stdout" not in inspect.signature(run_bounded_subprocess).parameters

    fake_bearer = "Bearer " + "synthetic-ci-token-98765"
    fake_pat = "ghp_" + "SyntheticToken123456789012"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_pwd = "password=" + "synthetic_secret_value"
    fake_pem = "-----BEGIN " + "PRIVATE KEY-----"
    fake_priv_hex = "0x" + "ab" * 32
    evm_data = "0x" + f"{1:064x}{0:064x}{1:064x}"

    payload = {
        "test/VfcsHarness.t.sol:VfcsHarness": {
            "test_results": {
                "test_vfcs_execute()": {
                    "status": "Success",
                    "reason": f"diag {fake_bearer} {fake_priv_hex}",
                    "decoded_logs": [fake_pat, fake_aws, fake_pwd, fake_pem],
                    "logs": [
                        {
                            "address": stateful.HARNESS_ADDRESS,
                            "topics": [stateful.OBSERVATION_TOPIC],
                            "data": evm_data,
                            "extra": fake_bearer,
                        },
                        {
                            "address": fake_bearer,
                            "topics": [fake_pat],
                            "data": fake_pwd,
                        },
                    ],
                }
            }
        }
    }
    script = (
        "import json, sys; "
        f"print(json.dumps({payload!r})); "
        f"sys.stderr.write({fake_bearer!r} + ' ' + {fake_pat!r} + '\\n')"
    )
    proc, report = run_bounded_json_subprocess(
        [sys.executable, "-c", script], cwd=tmp_path, timeout=5.0
    )
    assert proc.started and proc.return_code == 0 and report is not None

    # Returned stdout/stderr on BoundedProcessResult are always fully redacted.
    for secret in (
        "synthetic-ci-token-98765",
        fake_pat,
        fake_aws,
        "synthetic_secret_value",
        fake_pem,
        fake_priv_hex[2:],
    ):
        assert secret not in proc.stdout
        assert secret not in proc.stderr

    # Structured EVM log hex decodes intact while every credential in the JSON is redacted.
    test_entry = stateful.harness_test(report)
    assert test_entry is not None
    assert stateful.decode_events(test_entry) == ((1, 0, 1),)
    serialized_report = json.dumps(report)
    for secret in (
        "synthetic-ci-token-98765",
        fake_pat,
        fake_aws,
        "synthetic_secret_value",
        fake_pem,
        fake_priv_hex[2:],
    ):
        assert secret not in serialized_report

    # Direct _tail() redaction protects diagnostics even for direct callers of interpret().
    raw_tail = stateful._tail(f"prefix {fake_bearer} {fake_pat} {fake_pwd}")
    assert "synthetic-ci-token-98765" not in raw_tail
    assert fake_pat not in raw_tail
    assert "synthetic_secret_value" not in raw_tail

    # End-to-end interpret() preserves decoded EVM observations while redacting all diagnostic fields.
    from app.discovery.bounty.properties import build_property
    from app.discovery.bounty.stateful import (
        IdentityContext,
        Outcome,
        ToolStatus,
        _Base,
        bind_identity,
        build_harness,
        interpret,
    )
    from app.discovery.bounty.vfcs import stamp_source_identity
    from tests.test_phase52.phase52_support import (
        VULNERABLE_INIT,
        event_log,
        forge_json,
        init_sequence,
        model_of,
    )

    sources = {"Acct.sol": VULNERABLE_INIT}
    seq = stamp_source_identity(init_sequence(), sources)
    model = model_of(sources)
    spec = build_property(seq, model)
    identity = bind_identity(seq, model, sources, IdentityContext(), property_id=spec.property_id)
    harness = build_harness(seq, model, oracle=spec.oracle, sources=sources)
    assert harness is not None
    tools = ToolStatus("available", "available", "1.0.0", "0.8.30")
    base = _Base(seq, spec, spec.oracle, "default", identity, tools)

    ok_logs = [event_log(1, 0, 1), event_log(2, 0, 1), event_log(2, 1, 1), event_log(9, 2, 1)]
    ok_script = f"import json; print(json.dumps(json.loads({forge_json(ok_logs)!r})))"
    ok_proc, ok_report = run_bounded_json_subprocess(
        [sys.executable, "-c", ok_script], cwd=tmp_path, timeout=5.0
    )
    assert ok_proc.started and ok_report is not None
    ok_obs = interpret(
        base,
        harness,
        0,
        ok_proc.stdout,
        ok_proc.stderr,
        report=ok_report,
    )
    assert ok_obs.outcome is Outcome.PROPERTY_VIOLATED
    assert ok_obs.result is not None and ok_obs.result.call_results == (1, 1)

    fail_raw = forge_json([], "Failure", f"revert {fake_bearer} {fake_pat}") + f" {fake_pwd}"
    fail_obs = interpret(base, harness, 1, fail_raw, f"err {fake_aws} {fake_pem}")
    assert fail_obs.outcome is Outcome.EXECUTION_FAILED and fail_obs.result is not None
    for secret in (
        "synthetic-ci-token-98765",
        fake_pat,
        fake_aws,
        "synthetic_secret_value",
        fake_pem,
    ):
        assert secret not in fail_obs.reason
        assert secret not in fail_obs.stdout_tail
        assert secret not in fail_obs.result.failure_reason
        assert secret not in fail_obs.result.stdout_tail
        assert secret not in fail_obs.result.stderr_tail

    # Output-size cap and timeout fail closed and never return a parsed JSON report.
    capped_proc, capped_report = run_bounded_json_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.write('{\"k\":\"' + 'x'*4096 + '\"}')"],
        cwd=tmp_path,
        timeout=5.0,
        max_output_bytes=512,
    )
    assert capped_proc.output_limit_exceeded and capped_report is None

    timed_proc, timed_report = run_bounded_json_subprocess(
        [sys.executable, "-c", "import time; print('{}', flush=True); time.sleep(5)"],
        cwd=tmp_path,
        timeout=0.2,
    )
    assert timed_proc.timed_out and timed_report is None


def test_r2a_bounded_subprocess_enforces_timeout_during_large_stdin(tmp_path: Path) -> None:
    import time

    from app.discovery.process import run_bounded_subprocess

    # 1. Delayed reader must time out near the requested deadline instead of blocking stdin.write.
    started = time.monotonic()
    delayed = run_bounded_subprocess(
        [sys.executable, "-c", "import sys, time; time.sleep(0.65); sys.stdin.read()"],
        cwd=tmp_path,
        stdin="x" * (1024 * 1024),
        timeout=0.10,
    )
    elapsed = time.monotonic() - started
    assert delayed.started and delayed.timed_out and delayed.return_code is None
    assert elapsed < 0.50

    # 2. Responsive reader receives full multi-chunk stdin cleanly without deadlocking.
    payload = "a" * (512 * 1024)
    echoed = run_bounded_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.write(str(len(sys.stdin.read())))"],
        cwd=tmp_path,
        stdin=payload,
        timeout=5.0,
    )
    assert echoed.started and not echoed.timed_out and echoed.return_code == 0
    assert echoed.stdout == str(len(payload))

    # 3. Child exiting before reading large stdin handles EPIPE cleanly without erroring.
    early_exit = run_bounded_subprocess(
        [sys.executable, "-c", "print('done')"],
        cwd=tmp_path,
        stdin="z" * (1024 * 1024),
        timeout=5.0,
    )
    assert early_exit.started and not early_exit.timed_out and early_exit.return_code == 0
    assert early_exit.stdout.strip() == "done"
