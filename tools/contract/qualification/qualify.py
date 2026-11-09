# SPDX-License-Identifier: AGPL-3.0-or-later
"""Actions-only external supervisor. Never import/execute the estimator on the host."""
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
LIMIT = 512 * 1024 * 1024


def run_case(node, mode, index, seconds):
    start = time.monotonic()
    process = subprocess.Popen(
        [node, "--disable-warning=ExperimentalWarning", str(HERE / "case.mjs"), mode, str(index)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        env={"PATH": os.environ["PATH"], "TZ": "UTC"},
    )
    try:
        stdout, stderr = process.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise RuntimeError("external wall timeout") from None
    elapsed = time.monotonic() - start
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024
    if process.returncode or stderr or elapsed > seconds or rss > LIMIT:
        raise RuntimeError("case failed, stderr, timeout or memory ceiling")
    result = json.loads(stdout)
    if result.get("effectsAttempts") != [] or result.get("status") == "FAIL":
        raise RuntimeError("effect attempt or invalid result")
    return {**result, "wallSeconds": elapsed, "peakChildRssBytes": rss, "wallCeilingSeconds": seconds}


def main():
    # Verify the kernel-enforced cgroup, not merely a V8 heap/virtual-memory limit.
    group = Path("/proc/self/cgroup").read_text().strip().split("0::", 1)[1]
    cgroup = Path("/sys/fs/cgroup") / group.lstrip("/")
    maximum = (cgroup / "memory.max").read_text().strip()
    if maximum == "max" or not 0 < int(maximum) <= LIMIT:
        raise RuntimeError("512 MiB cgroup memory enforcement missing")
    if (cgroup / "memory.swap.max").read_text().strip() != "0":
        raise RuntimeError("swap must be disabled")
    interfaces = sorted(line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines() if ":" in line)
    if interfaces != ["lo"]:
        raise RuntimeError("network namespace isolation missing")
    vectors = json.loads((HERE / "cases.json").read_text())
    results = []
    for index in range(len(vectors["cases"])):
        results.append(run_case(sys.argv[1], "single", index, 10))
    # Two fresh process instances verify isolation independently of the CJS cache.
    repeat = run_case(sys.argv[1], "single", 0, 10)
    if repeat["scores"] != results[0]["scores"] or repeat["referenceYear"] != results[0]["referenceYear"]:
        raise RuntimeError("independent process isolation mismatch")
    results.append(repeat)
    results.append(run_case(sys.argv[1], "batch", 0, 300))
    events = dict(line.split() for line in (cgroup / "memory.events").read_text().splitlines())
    if int(events.get("oom", "0")) or int(events.get("oom_kill", "0")):
        raise RuntimeError("OOM is failure, never a score")
    print(json.dumps({
        "status": "PASS" if vectors["baselineStatus"] == "adopted" else "CAPTURE_ONLY_NOT_PASS",
        "kernelMemoryMaxBytes": int(maximum), "kernelMemoryPeakBytes": int((cgroup / "memory.peak").read_text()),
        "networkInterfaces": interfaces, "results": results,
    }, indent=2))
    if vectors["baselineStatus"] != "adopted":
        return 2
    return 0


try:
    sys.exit(main())
except Exception:
    print(json.dumps({"status": "FAIL", "reason": "qualification incomplete or ceiling/effects failure"}))
    sys.exit(1)
