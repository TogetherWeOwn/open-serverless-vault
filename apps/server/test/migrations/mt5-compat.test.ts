// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MT-5 N-1 compatibility (A1 section 2.6): the previous release's API
 * contract suite stays green against the new schema (proves rollback safety).
 *
 * WIRED, not yet active: there is no previous release. What runs now pins
 * the hook the contract suite will call and proves the gate is fail-closed:
 * the moment releases.json names a version, this test demands a real
 * compatibility result instead of passing vacuously.
 */
import { describe, expect, it } from "vitest";
import { checkN1Compat, RELEASES } from "./harness";

describe("MT-5 N-1 compatibility", () => {
  it("previous release contract suite is green on the new schema", () => {
    const result = checkN1Compat();
    if (RELEASES.released.length === 0) {
      expect(result.status).toBe("no-released-version");
      return;
    }
    expect(result.status, result.detail).toBe("pass");
  });
});
