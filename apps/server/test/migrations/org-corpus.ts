// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Offline org corpus. Counter bytes are syntax fixtures, NOT RSA ciphertext,
 * authenticated symmetric ciphertext, unlock vectors or reference-client output.
 * Keep the frozen schema fixtures unchanged; this is an additional test overlay.
 * Sources: org-crypto-review e396a06b-1a6b-4204-905b-c38bd1a65ab3 C5-C;
 * m2-spec 232e1a43-740c-4ac4-852e-437893892e8b §4.2 card 17-offline.
 */
function counterBase64(size: number, offset: number): string {
  return btoa(
    Array.from({ length: size }, (_, i) => String.fromCharCode((i + offset) % 256)).join(""),
  );
}

export const ORG_CORPUS_PROVENANCE = {
  kind: "synthetic-counter-bytes",
  claim: "syntax-and-storage-only",
  decryptable: false,
  source: "org-crypto-review@e396a06b-1a6b-4204-905b-c38bd1a65ab3 C5-C, §9",
  pending: ["MIG-01/MIG-03 real import", "AC-11 lab unlock and recovery"],
} as const;

export const ORG_VALUES = {
  membershipAkey: `3.${counterBase64(256, 17)}`,
  resetPasswordKey: `3.${counterBase64(256, 91)}`,
  currentKeySharing: `4.${counterBase64(256, 37)}`,
  symmetric: `2.${counterBase64(16, 1)}|${counterBase64(16, 33)}|${counterBase64(32, 65)}`,
} as const;

/** No cryptographic operations: negative cases exercise only the shared parser. */
export const ORG_KEY_SHARING_NEGATIVES = [
  { id: "empty", value: "" },
  { id: "headerless-one-part", value: counterBase64(256, 17) },
  { id: "headerless-two-part", value: `${counterBase64(16, 1)}|${counterBase64(32, 1)}` },
  { id: "headerless-three-part", value: ORG_VALUES.symmetric.slice(2) },
  ...[0, 1, 2, 5, 6, 7].map((type) => ({
    id: `wrong-type-${type}`,
    value: `${type}.${counterBase64(256, 17)}`,
  })),
  { id: "rsa-255", value: `3.${counterBase64(255, 17)}` },
  { id: "rsa-257", value: `4.${counterBase64(257, 17)}` },
  { id: "extra-part", value: `${ORG_VALUES.membershipAkey}|AAAA` },
  { id: "noncanonical-base64", value: `3.${counterBase64(256, 17).slice(0, -4)}AB==` },
  { id: "whitespace", value: `${ORG_VALUES.membershipAkey}\n` },
] as const;
