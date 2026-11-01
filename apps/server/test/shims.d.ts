// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Test-only ambient declarations. The R6 pattern tests inline `src/`
 * sources with Vite `?raw` imports (tests run inside workerd, where the
 * source tree is not on disk).
 */
declare module "*?raw" {
  const content: string;
  export default content;
}
