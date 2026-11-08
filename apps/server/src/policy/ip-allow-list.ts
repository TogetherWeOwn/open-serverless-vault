// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Offline full-address policy. No caller is wired here: a later enforcement
 * guard and dry-run must share matchesAllowList, not the display-IP helpers.
 */

type Address = { family: 4 | 6; bits: bigint };
type Network = Address & { prefix: number };
type ValidationFailure = {
  ok: false;
  reason: "invalid-list" | "invalid-entry";
  index: number | null;
};
export type AllowListValidation = { ok: true; entries: string[] } | ValidationFailure;
type Candidate = { ok: true; networks: Network[] } | ValidationFailure;

function parseIPv4(text: string): bigint | null {
  const octets = text.split(".");
  if (octets.length !== 4) return null;
  let bits = 0n;
  for (const octet of octets) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(octet) || Number(octet) > 255) return null;
    bits = (bits << 8n) | BigInt(octet);
  }
  return bits;
}

function parseAddress(value: unknown): Address | null {
  // Bounds precede splitting; the longest literal is an expanded mixed-tail IPv6.
  if (typeof value !== "string" || value.length === 0 || value.length > 45) return null;
  if (/[^0-9a-fA-F:.]/.test(value)) return null;
  if (!value.includes(":")) {
    const bits = parseIPv4(value);
    return bits === null ? null : { family: 4, bits };
  }

  let text = value;
  if (text.includes(".")) {
    const tailStart = text.lastIndexOf(":") + 1;
    const tail = parseIPv4(text.slice(tailStart));
    if (tail === null) return null;
    text = `${text.slice(0, tailStart)}${(tail >> 16n).toString(16)}:${(tail & 0xffffn).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] === "" ? [] : halves[0]!.split(":");
  const right = halves.length === 2 && halves[1] !== "" ? halves[1]!.split(":") : [];
  if (![...left, ...right].every((group) => /^[0-9a-fA-F]{1,4}$/.test(group))) return null;
  const explicit = left.length + right.length;
  if (halves.length === 1 ? explicit !== 8 : explicit >= 8) return null;
  const groups = [...left, ...Array<string>(8 - explicit).fill("0"), ...right];
  let bits = 0n;
  for (const group of groups) bits = (bits << 16n) | BigInt(`0x${group}`);
  return { family: 6, bits };
}

function isMapped(address: Address): boolean {
  return address.family === 6 && address.bits >> 32n === 0xffffn;
}

function normalize(address: Address): Address {
  return isMapped(address) ? { family: 4, bits: address.bits & 0xffffffffn } : address;
}

function mask(bits: bigint, family: 4 | 6, prefix: number): bigint {
  const hostBits = BigInt((family === 4 ? 32 : 128) - prefix);
  return (bits >> hostBits) << hostBits;
}

function parseEntry(value: unknown): Network | null {
  if (typeof value !== "string" || value.length === 0 || value.length > 49) return null;
  if (/[^0-9a-fA-F:./]/.test(value)) return null;
  const parts = value.split("/");
  if (parts.length > 2) return null;
  const address = parseAddress(parts[0]);
  if (address === null) return null;
  let prefix = address.family === 4 ? 32 : 128;
  if (parts.length === 2) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(parts[1]!)) return null;
    prefix = Number(parts[1]);
    if (prefix > (address.family === 4 ? 32 : 128)) return null;
  }
  // Mapping is recognized from the supplied bits BEFORE host-bit masking.
  if (isMapped(address)) {
    if (prefix < 96) return null;
    prefix -= 96;
  }
  const identity = normalize(address);
  return { family: identity.family, bits: mask(identity.bits, identity.family, prefix), prefix };
}

function parseCandidate(entries: unknown): Candidate {
  if (!Array.isArray(entries)) return { ok: false, reason: "invalid-list", index: null };
  const networks: Network[] = [];
  for (let index = 0; index < entries.length; index++) {
    const network = parseEntry(entries[index]);
    if (network === null) return { ok: false, reason: "invalid-entry", index };
    networks.push(network);
  }
  return { ok: true, networks };
}

function render(network: Network): string {
  if (network.family === 4) {
    const octets = [24n, 16n, 8n, 0n].map((shift) => Number((network.bits >> shift) & 255n));
    return `${octets.join(".")}/${network.prefix}`;
  }
  const groups = Array.from({ length: 8 }, (_, index) =>
    Number((network.bits >> BigInt((7 - index) * 16)) & 0xffffn),
  );
  let bestStart = -1;
  let bestLength = 1;
  for (let start = 0; start < groups.length; ) {
    if (groups[start] !== 0) {
      start++;
      continue;
    }
    let end = start;
    while (end < groups.length && groups[end] === 0) end++;
    if (end - start > bestLength) {
      bestStart = start;
      bestLength = end - start;
    }
    start = end;
  }
  const hex = groups.map((group) => group.toString(16));
  const text =
    bestStart < 0
      ? hex.join(":")
      : `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLength).join(":")}`;
  return `${text}/${network.prefix}`;
}

/** Validate the complete candidate; preserve order/duplicates and never echo input in errors. */
export function validateAllowList(entries: unknown): AllowListValidation {
  try {
    const candidate = parseCandidate(entries);
    return candidate.ok ? { ok: true, entries: candidate.networks.map(render) } : candidate;
  } catch {
    // Hostile non-JSON shapes (such as throwing accessors) cannot escape this boundary.
    return { ok: false, reason: "invalid-list", index: null };
  }
}

/** Total, fail-closed predicate over full literals. An empty list always denies. */
export function matchesAllowList(allowList: unknown, fullRequestAddress: unknown): boolean {
  try {
    const candidate = parseCandidate(allowList);
    if (!candidate.ok || candidate.networks.length === 0) return false;
    const parsed = parseAddress(fullRequestAddress);
    if (parsed === null) return false;
    const request = normalize(parsed);
    return candidate.networks.some(
      (network) =>
        network.family === request.family &&
        mask(request.bits, request.family, network.prefix) === network.bits,
    );
  } catch {
    return false;
  }
}
