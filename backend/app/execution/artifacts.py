"""Bounded, directory-relative reads from a completed container's output mount."""

from __future__ import annotations

import os
import stat

_MAX_NAME = 128
_MAX_FILE_BYTES = 65_536
_MAX_BYTES = 1_048_576
_MAX_FILES = 64
_MAX_ENTRIES = 1024
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class ArtifactLimitExceededError(ValueError):
    """The captured outputs exceeded the sandbox's collection budget."""


def collect_output_artifacts(output_dir: str) -> dict[str, str]:
    try:
        root = os.open(output_dir, _DIR_FLAGS)
    except OSError:
        return {}
    artifacts: dict[str, str] = {}
    entries_seen = 0
    bytes_read = 0

    def visit(parent: int, prefix: str) -> None:
        nonlocal entries_seen, bytes_read
        with os.scandir(parent) as entries:
            for entry in entries:
                entries_seen += 1
                if entries_seen > _MAX_ENTRIES:
                    raise ArtifactLimitExceededError("Too many entries in sandbox output")
                relative = prefix + entry.name
                if len(relative) > _MAX_NAME:
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        child = os.open(entry.name, _DIR_FLAGS, dir_fd=parent)
                        try:
                            visit(child, relative + "/")
                        finally:
                            os.close(child)
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                        fd = os.open(entry.name, flags, dir_fd=parent)
                        with os.fdopen(fd, "rb") as stream:
                            opened = os.fstat(fd)
                            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                                continue
                            limit = min(_MAX_FILE_BYTES, _MAX_BYTES - bytes_read)
                            if len(artifacts) >= _MAX_FILES or opened.st_size > limit:
                                raise ArtifactLimitExceededError(
                                    "Sandbox output exceeds artifact budget"
                                )
                            data = stream.read(limit + 1)
                            if len(data) > limit:
                                raise ArtifactLimitExceededError(
                                    "Sandbox output exceeds artifact budget"
                                )
                            bytes_read += len(data)
                            artifacts[relative] = data.decode("utf-8", errors="replace")
                except OSError:
                    # A vanished or unreadable path supplies no evidence.
                    continue

    try:
        visit(root, "")
    finally:
        os.close(root)
    return artifacts
