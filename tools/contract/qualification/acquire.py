# SPDX-License-Identifier: AGPL-3.0-or-later
"""Actions acquisition-phase verification; read archive members without extraction/execution."""
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
pin = json.loads((HERE / "artifact.json").read_text())
# Each downloaded input lives in a separate fresh directory. Scripts remain elsewhere.
with tempfile.TemporaryDirectory(prefix="estimator-metadata-") as directory:
    metadata_path = Path(directory) / "metadata.json"
    with urlopen("https://registry.npmjs.org/zxcvbn", timeout=30) as response:
        metadata_path.write_bytes(response.read())
    metadata = json.loads(metadata_path.read_bytes())
    published = metadata["time"][pin["version"]]
    assert published == pin["publishedAt"]
    age = datetime.now(timezone.utc) - datetime.fromisoformat(published.replace("Z", "+00:00"))
    assert age.total_seconds() >= 3 * 86400
    assert metadata["versions"][pin["version"]]["dist"]["integrity"] == pin["integrity"]
with tempfile.TemporaryDirectory(prefix="estimator-archive-") as directory:
    archive_path = Path(directory) / "artifact.tgz"
    with urlopen(pin["archiveUrl"], timeout=30) as response:
        archive_path.write_bytes(response.read())
    data = archive_path.read_bytes()
    assert len(data) == pin["archiveBytes"]
    assert hashlib.sha256(data).hexdigest() == pin["sha256"]
    assert "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode() == pin["integrity"]
    installed = (HERE.parent / "node_modules/zxcvbn").resolve(strict=True)
    manifest = json.loads((installed / "package.json").read_text())
    assert manifest["version"] == pin["version"] and manifest["main"] == pin["entry"]
    assert not manifest.get("dependencies") and not manifest.get("optionalDependencies")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        members = archive.getmembers()
        assert len(members) == 29 and all(member.isfile() for member in members)
        for name, digest in pin["files"].items():
            shipped = archive.extractfile("package/" + name).read()
            assert hashlib.sha256(shipped).hexdigest() == digest
            assert (installed / name).read_bytes() == shipped
        assert (installed / "LICENSE.txt").read_bytes() == archive.extractfile("package/LICENSE.txt").read()
print(json.dumps({"status": "verified-static-bytes", "pin": pin, "pnpm": "10.34.9", "scripts": "ignored; no exceptions"}, indent=2))
