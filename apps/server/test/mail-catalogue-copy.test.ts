// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { CATALOGUE } from "../src/mail/catalogue";

// OSV-EMAIL-002: original copy provenance subset, not full catalogue/override parity.
// Independently derived from the original email template catalogue v1.0 §5,
// not from catalogue.ts: SHA-256 of JSON.stringify([subject, body, reason]).
// EM-01 uses §5's expressly permitted configured validForMinutes substitution.
// These freeze copy provenance, not S4 sign-off. Intentional copy changes require
// the catalogue's S4-edited successor, not merely refreshing these digests.
const APPROVED_COPY = {
  "EM-01": "96173aba358f0888ec520f8427496370db53e2bf870187cf6f9de710118cc195",
  "EM-02": "0bea00f9fe4144ceaba977bc8b7612e944b2dfd2788045a8bf14d25a8da9bc16",
  "EM-03": "8178d0d5ea986bcceaf471a5ba7d26dc85de0ea4bc2e161889510aac791236e5",
  "EM-04": "42ca8351f190c16490ab46ee8b39d93afcf921a6dc91003688354fbe14261633",
  "EM-05": "9904ce3638a2b84e87136f33e860bfbea44ebc2cf5176f1437e7fc3de7845d90",
  "EM-06": "e9f235249d69fa45caf1eb31a154c42843f2d6283a6de985599504485825fb5c",
  "EM-07": "eb6e985580e6ff7a047dc817132bed25efe5574f1f3d841410fe809657032677",
  "EM-08": "097dfffcbcdddbbe04aedf5b058551bfbd5e8a99997ee088be6ff2b29e60a03c",
  "EM-09": "250150f9b8ce21743b01497df8985a8ce1fba6e479f63415f3c8981fb8317bbf",
  "EM-10": "16885ac426c1516520e770d87946f85f669068068fba810d5340c7443c355ed3",
  "EM-11": "c2c204c81acea231fc328c5f8472217bb3758f4d0e538b5dc922fb9e6d90975d",
  "EM-12": "7a71bd6a0cb7f2c9a97e7df85f9ceec6aa495d681410d58058ff5692187c3f33",
  "EM-13": "5c0a3527ce4e6ab28576e320f8a525f2e5c7071812bd0fd0028e4e857c6de7c5",
  "EM-14": "26bd85d3c0f827fdfdb715a21e37968ef4a80ca7f70e7dcaf7a7950fc366d31b",
  "EM-15": "6d32898c028421e5a63200b37579d3781f6dd897a22dc29340bf6512bd4781b3",
  "EM-16": "8ffa37c9764ec8f1067dc6617e0a3d1d6a1531079fb289881bf5d37445c2489f",
} as const;

describe("original catalogue copy (S4-pending)", () => {
  it("has exactly EM-01 through EM-16", () => {
    expect(Object.keys(CATALOGUE)).toEqual(Object.keys(APPROVED_COPY));
  });
  for (const id of Object.keys(APPROVED_COPY) as (keyof typeof APPROVED_COPY)[]) {
    it(`${id} preserves the catalogue's subject, canonical text and footer reason`, async () => {
      const { subject, body, reason } = CATALOGUE[id];
      const digest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(JSON.stringify([subject, body, reason])),
      );
      const hex = [...new Uint8Array(digest)]
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
      expect(hex).toBe(APPROVED_COPY[id]);
    });
  }
});
