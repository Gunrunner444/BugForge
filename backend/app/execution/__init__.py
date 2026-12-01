from __future__ import annotations

import shutil

from app.execution.base import ExecutionConfig, ExecutionResult, TestExecutor
from app.execution.docker_executor import DockerTestExecutor
from app.execution.local_executor import LocalTestExecutor

__all__ = [
    "TestExecutor",
    "ExecutionConfig",
    "ExecutionResult",
    "DockerTestExecutor",
    "LocalTestExecutor",
    "ExecutorFactory",
]


class ExecutorFactory:
    """Select the sandbox for repository and generated-code execution."""

    @staticmethod
    def create(prefer_docker: bool = True) -> TestExecutor:
        """Return a container executor. The host backend requires explicit injection."""
        if not prefer_docker or shutil.which("docker") is None:
            raise RuntimeError(
                "Docker is required for repository execution. Install and start Docker."
            )
        return DockerTestExecutor()
