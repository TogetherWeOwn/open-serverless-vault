// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The BCS-1 manifest and the artifact cache. Every client and tool binary is downloaded
 * from its official release URL, checked against the sha256 pinned in bcs-1.json, and only
 * then unpacked. A hash mismatch stops the lab: nothing unverified ever runs.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export interface Artifact {
  name?: string;
  family?: string;
  version: string;
  tag?: string;
  published?: string;
  asset: string;
  url: string;
  size?: number;
  sha256: string;
  unpack: "zip" | "appimage" | "binary";
}

export interface Manifest {
  set: string;
  frozen: string;
  floor: string;
  clients: Artifact[];
  tools: Artifact[];
}

export const LAB_DIR = fileURLToPath(new URL("../", import.meta.url));
export const MANIFEST_PATH = join(LAB_DIR, "bcs-1.json");

export function loadManifest(path = MANIFEST_PATH): Manifest {
  return JSON.parse(readFileSync(path, "utf8")) as Manifest;
}

/** Problems with a manifest's shape; empty when it is usable. */
export function checkManifest(m: Manifest): string[] {
  const problems: string[] = [];
  const all = [...m.clients, ...m.tools];
  for (const a of all) {
    const id = a.family ?? a.name ?? a.asset;
    if (!/^[0-9a-f]{64}$/.test(a.sha256)) problems.push(`${id}: sha256 is not 64 hex chars`);
    if (!a.url.startsWith("https://github.com/"))
      problems.push(`${id}: url is not a GitHub release`);
    if (!a.url.endsWith(`/${a.asset}`))
      problems.push(`${id}: url does not end with the asset name`);
    if (a.tag && !a.url.includes(`/download/${a.tag}/`))
      problems.push(`${id}: url is not under tag`);
    if (a.tag && !a.tag.endsWith(a.version)) problems.push(`${id}: tag and version disagree`);
  }
  const families = m.clients.map((c) => c.family);
  if (new Set(families).size !== families.length) problems.push("duplicate client family");
  return problems;
}

export function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/** Downloads (if needed) and verifies one artifact; returns the unpacked path. */
export async function ensureArtifact(a: Artifact, cacheDir: string): Promise<string> {
  mkdirSync(cacheDir, { recursive: true });
  const file = join(cacheDir, a.asset);
  if (!existsSync(file) || sha256File(file) !== a.sha256) {
    const res = await fetch(a.url, { redirect: "follow" });
    if (!res.ok) throw new Error(`download ${a.url}: HTTP ${res.status}`);
    const partial = `${file}.partial`;
    await writeFile(partial, Buffer.from(await res.arrayBuffer()));
    const got = sha256File(partial);
    if (got !== a.sha256) {
      rmSync(partial, { force: true });
      throw new Error(`sha256 mismatch for ${a.asset}: expected ${a.sha256}, got ${got}`);
    }
    renameSync(partial, file);
  }
  const out = join(cacheDir, `${a.asset}.d`);
  const stamp = join(out, ".sha256");
  if (existsSync(stamp) && readFileSync(stamp, "utf8") === a.sha256) return out;
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  if (a.unpack === "zip") {
    execFileSync("unzip", ["-q", "-o", file, "-d", out]);
  } else if (a.unpack === "appimage") {
    // Extracting avoids FUSE; the payload is the same signed-off build.
    chmodSync(file, 0o755);
    execFileSync(file, ["--appimage-extract"], { cwd: out, stdio: "ignore" });
  } else {
    execFileSync("cp", [file, join(out, "bin")]);
    chmodSync(join(out, "bin"), 0o755);
  }
  await writeFile(stamp, a.sha256);
  return out;
}
