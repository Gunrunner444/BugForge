"""Enforce per-module branch coverage in coverage.py JSON collected from backend."""
import json
import sys
from pathlib import Path

# A missing file, missing branch instrumentation or an untested decision fails the gate.
targets = {
    "app/security_testing/operator_auth.py": 0.90,
    "app/security_testing/rate_limit.py": 0.90,
    "app/execution/__init__.py": 0.90,
    "app/execution/docker_executor.py": 0.85,
    "app/domain/lifecycle_policy.py": 0.90,
    "app/security_testing/scope_guard.py": 0.90,
    "app/core/config.py": 0.90,
    "app/execution/artifacts.py": 0.90,
    "app/services/finding_lifecycle.py": 0.90,
    "app/security_testing/shared_rate.py": 0.90,
    "app/domain/trusted_evidence.py": 0.90,
}
files = json.loads(Path(sys.argv[1]).read_text())["files"]
for module, minimum in targets.items():
    counts = files[module]["summary"]
    covered, total = counts["covered_branches"], counts["num_branches"]
    if total == 0 or covered / total < minimum:
        raise SystemExit(f"{module}: {covered}/{total} branches, minimum {minimum:.0%}")
    print(f"{module}: {covered}/{total} branches")
