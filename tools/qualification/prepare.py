# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fetch inert, pinned qualification inputs. This is not an installer or executor."""
import base64
import hashlib
import io
import json
import pathlib
import sys
import tarfile
import urllib.request

MAX_DOWNLOAD = 32 * 1024 * 1024
HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepack", "postpack", "prepublishOnly")


def fetch(url):
    if not url.startswith("https://"):
        raise ValueError("HTTPS required")
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError("input exceeds download bound")
    return data


def pinned(item, directory, filename):
    directory.mkdir()  # Each downloaded object has its own new, empty directory.
    data = fetch(item["url"])
    if hashlib.sha256(data).hexdigest() != item["sha256"]:
        raise ValueError("SHA-256 mismatch: " + item["name"])
    (directory / filename).write_bytes(data)
    return data


def regular_members(data):
    result = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            if member.isdir():
                continue
            if not member.isfile() or member.name in result:
                raise ValueError("non-regular or duplicate tar member")
            if member.size > MAX_DOWNLOAD:
                raise ValueError("member exceeds bound")
            total += member.size
            if total > 128 * 1024 * 1024:
                raise ValueError("archive exceeds expanded bound")
            result[member.name] = archive.extractfile(member).read()
    return result


def prepare(pin_path, output):
    pins = json.loads(pin_path.read_text())
    output.mkdir()  # Refuse reuse/overwrite of a previous receipt directory.
    receipts = []
    for i, artifact in enumerate(pins["artifacts"]):
        directory = output / ("package-" + str(i))
        raw = pinned(artifact, directory, "artifact.tgz")
        sri = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
        if sri != artifact["sri"]:
            raise ValueError("SRI mismatch")
        members = regular_members(raw)
        manifest = json.loads(members["package/package.json"])
        if (manifest["name"], manifest["version"]) != (artifact["name"], artifact["version"]):
            raise ValueError("package identity mismatch")
        hooks = {k: manifest.get("scripts", {}).get(k) for k in HOOKS}
        if any(hooks[k] for k in ("preinstall", "install", "postinstall", "prepare")):
            raise ValueError("unreviewed lifecycle hook in harness graph")
        metadata = json.loads(fetch("https://registry.npmjs.org/" + artifact["name"] + "/" + artifact["version"]))
        if metadata["dist"]["integrity"] != sri:
            raise ValueError("registry integrity drift")
        (directory / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
        notices = {name: body.decode() for name, body in members.items()
                   if pathlib.PurePosixPath(name).name.lower().startswith(("license", "notice", "copying"))}
        if not notices and artifact["name"] != "cctv-age":
            raise ValueError("missing licence notice")
        receipts.append({**artifact, "hooks": hooks, "manifest": manifest,
                         "notices": notices, "members": {name: hashlib.sha256(body).hexdigest()
                                                       for name, body in members.items()}})
    for i, source in enumerate(pins["sources"]):
        directory = output / ("source-" + str(i))
        raw = pinned(source, directory, "input")
        if source["name"].startswith("cctv-"):
            members = regular_members(raw)
            files = {name.split("/", 1)[1]: body for name, body in members.items()}
            vectors = directory / "vectors"
            vectors.mkdir()
            actual = {name: hashlib.sha256(body).hexdigest() for name, body in files.items()
                      if name.startswith("age/testdata/")}
            if actual != source["files"]:
                raise ValueError("corpus membership or byte drift")
            for name in actual:
                leaf = name.removeprefix("age/testdata/")
                if not leaf or pathlib.PurePosixPath(leaf).name != leaf:
                    raise ValueError("unexpected vector path")
                (vectors / leaf).write_bytes(files[name])
            (directory / "README.md").write_bytes(files["age/README.md"])
    provenance_dir = output / "provenance"
    provenance_dir.mkdir()
    provenance = json.loads(fetch("https://registry.npmjs.org/-/npm/v1/attestations/age-encryption@0.3.1"))
    (provenance_dir / "registry.json").write_text(json.dumps(provenance, indent=2) + "\n")
    bundles = [a["bundle"] for a in provenance["attestations"]
               if a.get("predicateType") == "https://slsa.dev/provenance/v1"]
    if len(bundles) != 1:
        raise ValueError("expected one source provenance bundle")
    (provenance_dir / "bundle.json").write_text(json.dumps(bundles[0]) + "\n")
    (output / "artifact-inventory.json").write_text(json.dumps(receipts, indent=2) + "\n")
    print("Pinned inputs captured; integrity is NOT provenance verification or vector conformance.")


if __name__ == "__main__":
    prepare(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))
