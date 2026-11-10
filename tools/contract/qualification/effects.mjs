// SPDX-License-Identifier: AGPL-3.0-or-later
import { createRequire, syncBuiltinESMExports } from "node:module";

const require = createRequire(import.meta.url);

/** Bounded observation in addition to the external network namespace, not a security sandbox. */
export function denyEffects() {
  const attempts = [];
  const deny = (name) =>
    function deniedEffect() {
      attempts.push(name);
      throw new Error("qualification effect denied");
    };
  for (const name of ["fetch", "XMLHttpRequest", "WebSocket"])
    Object.defineProperty(globalThis, name, { configurable: true, value: deny(name) });
  for (const name of ["localStorage", "indexedDB"])
    Object.defineProperty(globalThis, name, { configurable: true, get: deny(`${name}.access`) });
  const methods = {
    "node:http": ["request", "get", "createServer"],
    "node:https": ["request", "get", "createServer"],
    "node:net": ["connect", "createConnection", "createServer"],
    "node:tls": ["connect", "createServer"],
    "node:dgram": ["createSocket"],
    "node:child_process": [
      "spawn",
      "spawnSync",
      "exec",
      "execSync",
      "execFile",
      "execFileSync",
      "fork",
    ],
    "node:fs": [
      "appendFile",
      "appendFileSync",
      "writeFile",
      "writeFileSync",
      "write",
      "writeSync",
      "mkdir",
      "mkdirSync",
      "mkdtemp",
      "mkdtempSync",
      "rename",
      "renameSync",
      "unlink",
      "unlinkSync",
      "rm",
      "rmSync",
      "rmdir",
      "rmdirSync",
      "link",
      "linkSync",
      "symlink",
      "symlinkSync",
      "truncate",
      "truncateSync",
      "createWriteStream",
      "chmod",
      "chmodSync",
      "chown",
      "chownSync",
      "utimes",
      "utimesSync",
      "copyFile",
      "copyFileSync",
      "cp",
      "cpSync",
    ],
  };
  for (const [name, keys] of Object.entries(methods)) {
    const module = require(name);
    for (const key of keys) module[key] = deny(`${name}.${key}`);
  }
  const fs = require("node:fs");
  for (const key of ["open", "openSync"]) {
    const original = fs[key];
    fs[key] = (path, flags, ...args) => {
      if (flags !== "r" && flags !== "rs" && flags !== 0) return deny(`fs.${key}:write`)();
      return original(path, flags, ...args);
    };
  }
  const promises = require("node:fs/promises");
  for (const key of [
    "appendFile",
    "writeFile",
    "mkdir",
    "mkdtemp",
    "rename",
    "unlink",
    "rm",
    "rmdir",
    "link",
    "symlink",
    "truncate",
    "chmod",
    "chown",
    "utimes",
    "copyFile",
    "cp",
  ])
    promises[key] = deny(`fs.promises.${key}`);
  const open = promises.open;
  promises.open = (path, flags, ...args) => {
    if (flags !== "r" && flags !== "rs" && flags !== 0) return deny("fs.promises.open:write")();
    return open(path, flags, ...args);
  };
  for (const name of ["node:dns", "node:dns/promises"]) {
    const dns = require(name);
    for (const key of Object.keys(dns))
      if (/^(lookup|resolve|reverse|setServers)/.test(key) && typeof dns[key] === "function")
        dns[key] = deny(`${name}.${key}`);
    for (const key of Object.getOwnPropertyNames(dns.Resolver.prototype))
      if (/^(resolve|reverse|setServers)/.test(key))
        dns.Resolver.prototype[key] = deny(`${name}.Resolver.${key}`);
  }
  for (const key of Object.keys(console))
    if (typeof console[key] === "function") console[key] = deny(`console.${key}`);
  syncBuiltinESMExports();
  return attempts;
}
