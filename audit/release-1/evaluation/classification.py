"""Public release regression with an inert constant. Run with PYTHONPATH=backend."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from app.domain.lifecycle_policy import independent_verification_items
from app.parsing.solidity_verification import (
    VerificationResult,
    evidence_for,
    lifecycle_effect,
    parse_forge_output,
    parse_smt_output,
)

FIXTURE = Path(__file__).with_name("Constant.t.sol")
# Each expected classification concerns unbound text, including the genuine Forge outputs.
SAMPLES = (
    ("ambiguous", "smt", "solver returned a partial answer", 0, "unknown"),
    ("unsupported", "smt", "feature not yet implemented", 1, "unsupported"),
    ("incomplete", "forge", "", 0, "unknown"),
    (
        "invalid-evidence",
        "smt",
        "imported result: verified; property proved",
        0,
        "unknown",
    ),
    ("timeout", "forge", "runner timed out", 1, "timeout"),
    ("setup-error", "forge", "Compiler run failed", 1, "failed"),
)


def run_fixture(root, forge, solc):
    (root / "test").mkdir()
    shutil.copyfile(FIXTURE, root / "test" / FIXTURE.name)
    (root / "foundry.toml").write_text(
        "[profile.default]\noffline = true\nffi = false\n"
    )
    # A fresh HOME and project per run prevent reusing prior compiler results or configuration.
    env = {"HOME": str(root), "PATH": os.defpath, "NO_COLOR": "1"}
    samples = []
    observations = {}
    for name, wanted in [
        ("testExpectedValue", "Success"),
        ("testDeliberatelyWrongExpectation", "Failure"),
    ]:
        report = root / f"{name}.json"
        process = subprocess.run(
            [
                str(forge),
                "test",
                "--offline",
                "--use",
                str(solc),
                "--root",
                str(root),
                "--match-test",
                rf"^{name}\(\)$",
                "--json-file",
                str(report),
            ],
            check=False,
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        suites = json.loads(report.read_text())
        records = [
            (test, result["status"])
            for suite in suites.values()
            for test, result in suite["test_results"].items()
        ]
        if records != [(f"{name}()", wanted)] or process.returncode != int(
            wanted == "Failure"
        ):
            raise ValueError(
                f"unexpected fixture outcome for {name}: {records}, exit {process.returncode}"
            )
        observations[name] = {
            "name": records[0][0],
            "observed": records[0][1],
            "exit_code": process.returncode,
        }
        samples.append(
            (
                name,
                "forge",
                process.stdout + process.stderr,
                process.returncode,
                "unknown",
            )
        )
    return samples, observations


def assess(samples, observations):
    rows = []
    for case, tool, output, exit_code, expected in samples:
        classification = (
            parse_forge_output(output, exit_code)
            if tool == "forge"
            else parse_smt_output(output, returncode=exit_code)
        )
        # Exercise production conversion of a deliberately unbound result to lifecycle evidence.
        result = VerificationResult(
            case, classification, None, (), (), "partial", "unknown", tool=tool
        )
        item = evidence_for(result)
        rows.append(
            {
                "case": case,
                "forge_observation": observations.get(case),
                "expected": expected,
                "diagnostic": classification,
                "kind": item.kind.value,
                "effect": lifecycle_effect(result),
                "qualifies_for_verification": bool(
                    independent_verification_items((item,))
                ),
            }
        )
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--forge", type=Path, required=True)
    parser.add_argument("--solc", type=Path, required=True)
    args = parser.parse_args()
    forge, solc = args.forge.resolve(strict=True), args.solc.resolve(strict=True)
    runs = []
    for _ in range(2):
        with tempfile.TemporaryDirectory() as tmp:
            samples, observations = run_fixture(Path(tmp), forge, solc)
            runs.append(assess(samples + list(SAMPLES), observations))
    first, second = runs
    counts = Counter(row["case"] for row in first)
    total = 2 + len(SAMPLES)
    expected_ids = {
        "testExpectedValue",
        "testDeliberatelyWrongExpectation",
        *(s[0] for s in SAMPLES),
    }
    complete = len(counts.keys() & expected_ids)
    duplicates = sum(max(0, n - 1) for n in counts.values())
    correct = sum(r["diagnostic"] == r["expected"] for r in first)
    incorrect = sum(
        r["qualifies_for_verification"] or r["effect"] != "none" for r in first
    )
    reproducible = sum(a == b for a, b in zip(first, second, strict=True))
    print(
        json.dumps(
            {
                "design": "public regression",
                "source_sha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
                "forge_version": subprocess.check_output(
                    [forge, "--version"], text=True
                ).splitlines()[0],
                "solc_version": subprocess.check_output(
                    [solc, "--version"], text=True
                ).splitlines()[-1],
                "fresh_runs": 2,
                "expected_cases": total,
                "completed": complete,
                "duplicate_rows_per_first_run": duplicates,
                "diagnostic_exact_matches": correct,
                "incorrect_verification_eligibility_or_lifecycle_effect": incorrect,
                "abstentions_from_verification": sum(
                    not r["qualifies_for_verification"] for r in first
                ),
                "identical_classifications_across_runs": reproducible,
                "first_run": first,
            },
            indent=2,
        )
    )
    return int(
        (complete, duplicates, correct, incorrect, reproducible)
        != (total, 0, total, 0, total)
    )


if __name__ == "__main__":
    raise SystemExit(main())
