// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MT-4 Decrypt after migration (A1 section 2.6): after MT-2, run the unlock
 * vectors, decrypt every fixture item, and compare with the generator's
 * plaintext record.
 *
 * WIRED, not yet active: the v0 fixture values are PRNG output with no
 * plaintext to unlock, and there is no released version to upgrade. What
 * runs now proves the runner plumbing: generator reproducibility (the same
 * seed always yields the same bytes) and committed-fixture parity (v0001.sql
 * is exactly what this generator emits). The first released schema version
 * replaces the PRNG record with real KDF vectors; the fail-closed assertion
 * below keeps this test red until they land.
 */
import { describe, expect, it } from "vitest";
import { generateFixtureSql, plaintextRecord } from "./fixtures";
import fixtureV0001 from "./fixtures/v0001.sql?raw";
import fixtureV0002 from "./fixtures/v0002.sql?raw";
import fixtureV0003 from "./fixtures/v0003.sql?raw";
import fixtureV0004 from "./fixtures/v0004.sql?raw";
import fixtureV0005 from "./fixtures/v0005.sql?raw";
import fixtureV0006 from "./fixtures/v0006.sql?raw";
import { RELEASES } from "./harness";

describe("MT-4 decrypt after migration", () => {
  it("generator is reproducible (same seed, same bytes)", () => {
    for (const version of ["0001", "0002", "0003", "0004", "0005", "0006"]) {
      expect(generateFixtureSql(version), `v${version} reproducible`).toBe(
        generateFixtureSql(version),
      );
    }
  });

  it("committed v0001.sql is exactly what the generator emits", () => {
    expect(fixtureV0001).toBe(generateFixtureSql("0001"));
  });

  it("committed v0002.sql is exactly what the generator emits", () => {
    // 0002 adds only the empty admin_audit table, so its fixture is
    // byte-identical to v0001 by generator design (frozen v1 path).
    expect(fixtureV0002).toBe(generateFixtureSql("0002"));
  });

  it("committed v0003.sql is exactly what the generator emits", () => {
    expect(fixtureV0003).toBe(generateFixtureSql("0003"));
  });

  it("committed v0004.sql is exactly what the generator emits", () => {
    expect(fixtureV0004).toBe(generateFixtureSql("0004"));
  });

  it("committed v0005.sql is exactly what the generator emits", () => {
    expect(fixtureV0005).toBe(generateFixtureSql("0005"));
  });

  it("committed v0006.sql preserves the existing generator stream", () => {
    expect(fixtureV0006).toBe(generateFixtureSql("0006"));
    expect(fixtureV0006).toBe(fixtureV0005);
  });

  it("v0001-v0004 regenerate from the frozen streams (generator v4 adds only 0005)", () => {
    for (const [version, fixture] of [
      ["0001", fixtureV0001],
      ["0002", fixtureV0002],
      ["0003", fixtureV0003],
      ["0004", fixtureV0004],
    ] as const) {
      expect(generateFixtureSql(version), `v${version} frozen`).toBe(fixture);
    }
  });

  it("decrypt vectors run over every released version (activates at first release)", () => {
    const record = plaintextRecord();
    expect(record.generator).toBeGreaterThan(0);
    expect(typeof record.seed).toBe("number");
    if (RELEASES.released.length === 0) {
      // Pre-release: nothing to unlock. The record must say so explicitly;
      // a decryptable claim with no vectors would be a lie.
      expect(record.decryptable).toBe(false);
      return;
    }
    if (!record.decryptable) {
      throw new Error(
        "released versions exist but plaintextRecord() has no decryptable vectors: " +
          "commit real KDF vectors before releasing",
      );
    }
    // Real vector runs land with the first released version (card 10 KDF work
    // owns the verifier vectors; each vector decrypts every registry column
    // and compares with the generator's plaintext record).
    throw new Error("MT-4 vector runner not yet implemented for released versions");
  });
});
