# SPDX-License-Identifier: AGPL-3.0-or-later
"""Probe existing unprivileged launch prerequisites, never a reader or target."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile


DRIVER = Path("/opt/hostedtoolcache/go/1.26.10/x64/bin/go")
DRIVER_HASH = "9c2a37ae5b21ba1d5a004bb9ab4d0c64de6fc5778e9d30487adccea62678b8b5"
OUTPUT_LIMIT = 65536


def identity(path):
    if not path.is_file():
        return {"path": str(path), "status": "ABSENT"}
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    return {"path": str(path.resolve()), "bytes": path.stat().st_size, "sha256": digest}


def probe_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (OUTPUT_LIMIT, OUTPUT_LIMIT))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def probe(command, environment, cwd):
    # Only fixed platform launchers and /usr/bin/true are operands. These limits
    # bound the probe, not the future reader's required aggregate resource tree.
    if any(not Path(path).is_file() for path in (command[0], "/usr/bin/true")):
        return {"command": command, "status": "UNAVAILABLE", "reason": "missing platform file"}
    with tempfile.TemporaryFile() as output:
        try:
            child = subprocess.Popen(
                command, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT, close_fds=True,
                start_new_session=True, preexec_fn=probe_limits,
            )
        except OSError as error:
            return {"command": command, "status": "UNAVAILABLE", "reason": str(error)}
        timed_out = False
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        output.seek(0)
        data = output.read(OUTPUT_LIMIT + 1)
        return {
            "command": command,
            "exitCode": child.returncode,
            "timedOut": timed_out,
            "outputBytes": len(data),
            "output": data[:OUTPUT_LIMIT].decode("utf-8", errors="replace"),
            "status": "STARTED" if child.returncode == 0 and not timed_out
            and len(data) < OUTPUT_LIMIT else "UNAVAILABLE",
        }


def observe():
    assert os.environ.get("GITHUB_ACTIONS") == "true", "Actions-only capability observation"
    driver = identity(DRIVER)
    matched = (
        os.environ.get("ImageOS") == "ubuntu26"
        and os.environ.get("ImageVersion") == "20261101.186.1"
        and driver.get("path") == str(DRIVER)
        and driver.get("bytes") == 15456399
        and driver.get("sha256") == DRIVER_HASH
    )
    result = {
        "schema": 1,
        "head": os.environ["QUAL_HEAD_SHA"],
        "run": os.environ["GITHUB_RUN_ID"],
        "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "job": os.environ["GITHUB_JOB"],
        "platform": {key: os.environ.get(key) for key in ("ImageOS", "ImageVersion")},
        "driver": driver,
        "acceptedIdentityMatches": matched,
        "launcherFiles": [identity(Path(path)) for path in (
            "/usr/bin/bwrap", "/usr/bin/nsjail", "/usr/bin/systemd-run", "/usr/bin/unshare",
        )],
        "identity": {"uid": os.getuid(), "gid": os.getgid()},
        "readerExecution": "NOT_RELEASED",
        "targetAccessed": False,
        "claim": "Prerequisite probes only; STARTED does not prove reader enforcement.",
        "unprovedControls": [
            "final immutable driver/input boundary and recheck",
            "single fixed archive member selection and noexec input",
            "zero capabilities, no-new-privileges and minimal filesystem/runtime mounts",
            "credential/socket isolation and inbound/outbound/metadata network denial",
            "effective aggregate memory/CPU/process, scratch, output and tree termination bounds",
            "all harmless boundary-negative controls before target parsing",
        ],
        "probes": {},
    }
    if not matched or os.getuid() == 0:
        result["stop"] = "accepted platform/driver mismatch or privileged caller"
        return result
    with tempfile.TemporaryDirectory(prefix="reader-prerequisites-") as scratch:
        # The user bus address is only a prerequisite of the trusted systemd
        # client. Its manager environment is NOT accepted as a reader boundary.
        environment = {"PATH": "/usr/bin:/bin", "HOME": scratch, "LANG": "C"}
        runtime = f"/run/user/{os.getuid()}"
        if Path(runtime).is_dir():
            environment["XDG_RUNTIME_DIR"] = runtime
            environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={runtime}/bus"
        result["probes"]["unprivilegedNetworkNamespace"] = probe(
            ["/usr/bin/unshare", "--user", "--map-current-user", "--net", "--", "/usr/bin/true"],
            environment, scratch,
        )
        result["probes"]["userResourceService"] = probe([
            "/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet",
            "--property=MemoryMax=536870912", "--property=CPUQuota=100%",
            "--property=TasksMax=16", "--property=RuntimeMaxSec=5s",
            "--property=NoNewPrivileges=yes", "--property=LimitCORE=0", "/usr/bin/true",
        ], environment, scratch)
    result["stop"] = "reader boundary not implemented or proved; do not invoke reader"
    return result


if __name__ == "__main__":
    observation = observe()
    with Path(sys.argv[1]).open("x") as output:
        json.dump(observation, output, indent=2)
        output.write("\n")
    # Probe output is artifact data only, never emitted as workflow commands.
    print("Reader prerequisite observation saved; reader execution NOT RELEASED.")
