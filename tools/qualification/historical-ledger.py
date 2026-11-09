# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read one fixed inert historical member; never extract or execute an archive."""
import hashlib
import json
from pathlib import Path
import sys
import zipfile

archive, output = map(Path, sys.argv[1:])
assert archive.stat().st_size <= 8 * 1024 * 1024, "historical archive bound"
archive_bytes = archive.read_bytes()
assert hashlib.sha256(archive_bytes).hexdigest() == (
    "7b10ddf06bb55abc7d6b48c9b0271119cb13767c72a7c1d8dcd65aea23b413c9"
), "historical archive identity"
with zipfile.ZipFile(archive) as zipped:
    selected = [i for i in zipped.infolist() if i.filename == "qualification-results/cctv.jsonl"]
    assert len(selected) == 1 and not selected[0].is_dir(), "historical member selector"
    assert selected[0].file_size <= 1024 * 1024, "historical member bound"
    ledger = zipped.read(selected[0])
assert hashlib.sha256(ledger).hexdigest() == (
    "f5ff86ddf68acc220ce3d857dde68f4d5490f99d02d29ce33264d7708e2fbaa9"
), "historical ledger identity"
rows = [json.loads(line) for line in ledger.splitlines()]
assert len(rows) == 441, "historical row count"
assert {status: sum(row["status"] == status for row in rows)
        for status in ("PASS", "FAIL", "ERROR", "SKIP")} == {
    "PASS": 326, "FAIL": 23, "ERROR": 50, "SKIP": 42
}, "historical adverse totals"
with output.open("xb") as destination:
    destination.write(ledger)
