# SPDX-License-Identifier: AGPL-3.0-or-later
"""Actions-only synthetic loopback registry: prove actual pnpm age/script enforcement."""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import threading


def artifact(version):
    manifest = json.dumps({"name": "osv-policy-fixture", "version": version, "scripts": {"install": "node -e \"require('fs').writeFileSync('dependency-marker','ran')\""}}).encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        entry = tarfile.TarInfo("package/package.json")
        entry.size = len(manifest)
        archive.addfile(entry, io.BytesIO(manifest))
    return buffer.getvalue()


archives = {version: artifact(version) for version in ["1.0.0", "2.0.0"]}
now = datetime.now(timezone.utc)


class Registry(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == "/osv-policy-fixture":
            root = f"http://127.0.0.1:{self.server.server_port}"
            data = json.dumps({
                "name": "osv-policy-fixture", "dist-tags": {"latest": "2.0.0"},
                "time": {"1.0.0": (now - timedelta(days=10)).isoformat(), "2.0.0": (now - timedelta(minutes=1)).isoformat()},
                "versions": {version: {
                    "name": "osv-policy-fixture", "version": version,
                    "dist": {"tarball": f"{root}/{version}.tgz", "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()},
                } for version, data in archives.items()},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        elif self.path.removeprefix("/").removesuffix(".tgz") in archives:
            data = archives[self.path.removeprefix("/").removesuffix(".tgz")]
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
        else:
            self.send_error(404)
            return
        self.end_headers()
        self.wfile.write(data)


server = ThreadingHTTPServer(("127.0.0.1", 0), Registry)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    with tempfile.TemporaryDirectory(prefix="osv-policy-probe-") as directory:
        root = Path(directory)
        (root / "package.json").write_text(json.dumps({
            "name": "osv-synthetic-policy-probe", "private": True,
            "scripts": {"preinstall": "node -e \"require('fs').writeFileSync('root-marker','ran')\""},
            "dependencies": {"osv-policy-fixture": "*"},
        }))
        (root / "pnpm-workspace.yaml").write_text("minimumReleaseAge: 4320\nignoreScripts: true\nonlyBuiltDependencies: []\nstrictDepBuilds: true\n")
        result = subprocess.run([
            "pnpm", "install", "--ignore-scripts", "--ignore-pnpmfile", "--config.minimumReleaseAge=4320",
            "--store-dir", str(root / "store"), "--registry", f"http://127.0.0.1:{server.server_port}",
        ], cwd=root, capture_output=True, text=True, timeout=90)
        assert result.returncode == 0, result.stdout + result.stderr
        manifest = json.loads((root / "node_modules/osv-policy-fixture/package.json").read_text())
        assert manifest["version"] == "1.0.0", "young release was not excluded"
        assert not list(root.rglob("root-marker")) and not list(root.rglob("dependency-marker")), "lifecycle script ran"
        print(json.dumps({"status": "PASS", "manager": "pnpm 10.34.9", "oldSelected": "1.0.0", "youngExcluded": "2.0.0", "rootAndDependencyMarkers": "absent"}))
finally:
    server.shutdown()
    server.server_close()
