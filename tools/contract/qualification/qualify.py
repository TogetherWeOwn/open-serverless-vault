# SPDX-License-Identifier: AGPL-3.0-or-later
"""Actions-only external supervisor. Never import/execute the estimator on the host."""
import json
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
LIMIT = 512 * 1024 * 1024


def run_case(node, mode, index, seconds):
    record = {"mode": mode, "caseIndex": index, "wallCeilingSeconds": seconds}
    start = time.monotonic()
    process = subprocess.Popen(
        [node, "--disable-warning=ExperimentalWarning", str(HERE / "case.mjs"), mode, str(index)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        env={"PATH": os.environ["PATH"], "TZ": "UTC"},
    )
    failure = None
    try:
        stdout, stderr = process.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        failure = "external-wall-timeout"
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate(timeout=2)
    elapsed = time.monotonic() - start
    # Linux reports the maximum across reaped children. This is NOT per-case RSS.
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024
    record.update(wallSeconds=elapsed, cumulativeMaxChildRssBytes=rss,
                  exitCode=process.returncode, stderrPresent=bool(stderr))
    try:
        if len(stdout) > 65536:
            raise ValueError("bounded output required")
        result = json.loads(stdout)
        if not isinstance(result, dict):
            raise ValueError("object required")
        attempts = result.get("effectsAttempts")
        if not isinstance(attempts, list) or len(attempts) > 128 or not all(
                isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_:.-]{1,96}", value) for value in attempts):
            raise ValueError("invalid attempt ledger")
        record["effectsAttempts"] = attempts
        year = result.get("referenceYear")
        if type(year) is int and 1900 <= year <= 2200:
            record["referenceYear"] = year
        if attempts:
            failure = failure or "effect-attempt"
        if result.get("status") == "FAIL":
            failure = failure or "case-assertion-failure"
        else:
            assert result.get("identity") == "zxcvbn-4.4.2-empty-context-v1"
            assert result.get("loader") == "Node native TypeScript + CommonJS lib/main.js"
            assert re.fullmatch(r"v22\.\d+\.\d+", result.get("node", ""))
            assert result.get("baselineStatus") in ["adopted", "capture-pending-independent-adoption"]
            assert result.get("mode") == mode and "referenceYear" in record
            scores = result.get("scores")
            assert isinstance(scores, list) and len(scores) == (256 if mode == "batch" else 1)
            assert all(isinstance(row, dict) and re.fullmatch(r"[a-z0-9-]{1,64}", row.get("id", ""))
                       and type(row.get("score")) is int and 0 <= row["score"] <= 4 for row in scores)
            for key in ["node", "loader", "identity", "baselineStatus"]:
                record[key] = result[key]
            record["scores"] = [{"id": row["id"], "score": row["score"]} for row in scores]
    except (AssertionError, ValueError, TypeError, UnicodeDecodeError):
        failure = failure or "invalid-structured-output"
    if process.returncode or stderr or elapsed > seconds or rss > LIMIT:
        failure = failure or "exit-stderr-or-resource-failure"
    record["status"] = "FAIL" if failure else "PASS"
    if failure:
        record["failureKind"] = failure
    return record


def qualify(node):
    results = []
    report = {"status": "FAIL", "results": results}
    try:
        # Verify kernel enforcement, not merely a V8 heap/virtual-memory limit.
        group = Path("/proc/self/cgroup").read_text().strip().split("0::", 1)[1]
        cgroup = Path("/sys/fs/cgroup") / group.lstrip("/")
        maximum = (cgroup / "memory.max").read_text().strip()
        if maximum == "max" or not 0 < int(maximum) <= LIMIT:
            raise RuntimeError("memory-enforcement-missing")
        if (cgroup / "memory.swap.max").read_text().strip() != "0":
            raise RuntimeError("swap-enforcement-missing")
        interfaces = sorted(line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines() if ":" in line)
        if interfaces != ["lo"]:
            raise RuntimeError("network-isolation-missing")
        report.update(kernelMemoryMaxBytes=int(maximum), networkInterfaces=interfaces)
        vectors = json.loads((HERE / "cases.json").read_text())
        cases = [("single", i, 10) for i in range(len(vectors["cases"]))]
        cases.extend([("single", 0, 10), ("batch", 0, 300)])
        for mode, index, seconds in cases:
            result = run_case(node, mode, index, seconds)
            result["caseId"] = vectors["cases"][index]["id"] if mode == "single" else "batch-256"
            results.append(result)
            if result["status"] != "PASS":
                raise RuntimeError("child-qualification-failed")
        if results[-2]["scores"] != results[0]["scores"] or results[-2]["referenceYear"] != results[0]["referenceYear"]:
            raise RuntimeError("process-isolation-mismatch")
        events = dict(line.split() for line in (cgroup / "memory.events").read_text().splitlines())
        report.update(kernelMemoryPeakBytes=int((cgroup / "memory.peak").read_text()), memoryEvents=events)
        if int(events.get("oom", "0")) or int(events.get("oom_kill", "0")):
            raise RuntimeError("oom-is-failure")
        report["status"] = "PASS" if vectors["baselineStatus"] == "adopted" else "CAPTURE_ONLY_NOT_PASS"
        return report, 0 if report["status"] == "PASS" else 2
    except RuntimeError as error:
        report["failureKind"] = str(error)
    except Exception:
        report["failureKind"] = "qualification-infrastructure-incomplete"
    # Retain kernel OOM evidence even when an earlier child failed or was killed.
    if "cgroup" in locals():
        try:
            events = dict(line.split() for line in (cgroup / "memory.events").read_text().splitlines())
            report.update(memoryEvents=events, kernelMemoryPeakBytes=int((cgroup / "memory.peak").read_text()))
            if int(events.get("oom", "0")) or int(events.get("oom_kill", "0")):
                report["failureKind"] = "oom-is-failure"
        except OSError:
            report["kernelFailureEvidence"] = "unavailable"
    return report, 1


if __name__ == "__main__":
    report, code = qualify(sys.argv[1])
    print(json.dumps(report, indent=2))
    sys.exit(code)
