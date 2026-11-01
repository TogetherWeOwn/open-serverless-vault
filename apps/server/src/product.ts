// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Single source of truth for the product name and the troubleshooting-code prefix.
 * Diagnostics codes are written `<PREFIX>-Dnnn` in code and docs.
 */
export const PRODUCT = {
  name: "Open Serverless Vault",
  /** Troubleshooting-code prefix (the `OSV-Dnnn` codes). */
  codePrefix: "OSV",
} as const;

export type DiagnosticId = `D${number}`;

/** Formats a troubleshooting code, e.g. `diagnosticCode("D301")` → `"OSV-D301"`. */
export function diagnosticCode(id: DiagnosticId): `${typeof PRODUCT.codePrefix}-${DiagnosticId}` {
  return `${PRODUCT.codePrefix}-${id}`;
}
