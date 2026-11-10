// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { CASES } from "../src/cases/index.ts";
import { loadCorpus } from "../src/corpus.ts";
import { equals, status } from "../src/expect.ts";
import type { Captured } from "../src/types.ts";

const range = (start: number, end: number) =>
  Array.from({ length: end - start + 1 }, (_, i) => i + start);

// Pinned route-table ordinals, not a count derived from the manifest being checked.
// Exclusions are documented in corpus/README.md. Changes need a source/scope review.
const PERSONAL_ROWS: Record<string, number[]> = {
  "A.2": range(1, 5),
  "A.5": [18, 20, 21, 22],
  "B.1": [...range(1, 8), ...range(10, 26), 29],
  "B.2": range(1, 3),
  "B.3": range(1, 6),
  "B.4": [4],
  "C.1": range(1, 5),
  "C.2": [1, ...range(4, 9)],
  "C.4": [...range(1, 19), ...range(21, 24)],
  "C.7": range(1, 7),
  "H.1": range(1, 18),
};

function response(id: string): Captured {
  const fixture = loadCorpus().fixtures.get(id);
  if (!fixture) throw new Error(`missing offline fixture ${id}`);
  return {
    status: fixture.response.status,
    headers: fixture.response.headers ?? {},
    text: fixture.response.text ?? JSON.stringify(fixture.response.json),
    json: fixture.response.json,
  };
}

describe("personal offline source contracts", () => {
  it("retains every scoped source-table row, including aliases and removed routes", () => {
    const { manifest } = loadCorpus();
    for (const [section, ordinals] of Object.entries(PERSONAL_ROWS)) {
      const actual = manifest.rows
        .filter((r) => r.source.section === section)
        .map((r) => Number(r.source.row))
        .sort((a, b) => a - b);
      expect(actual, section).toEqual(ordinals);
    }
  });

  it("retains descriptive client-called absent routes and unresolved scenarios", () => {
    const { manifest } = loadCorpus();
    const ids = manifest.rows
      .filter((r) => !Object.hasOwn(PERSONAL_ROWS, r.source.section))
      .map((r) => r.id)
      .sort();
    expect(ids).toEqual([
      "R2-A10-passkey-options",
      "R2-A10-registration-clicked",
      "R2-B-negative-device-deactivate",
      "R2-B-negative-device-delete",
      "R2-B-negative-resend-otp",
      "R2-B-negative-verify-devices-post",
      "R2-B-negative-verify-devices-put",
      "R2-C-negative-folders-bulk",
      "R2-guard-body",
      "R2-prelogin-decoy",
    ]);
  });

  it("keeps secure-note alias requests and projections on type 2", () => {
    const { fixtures } = loadCorpus();
    for (const ordinal of ["05", "06", "07"]) {
      const fixture = fixtures.get(`R2-C2-${ordinal}-example-offline`);
      expect(fixture?.request.json).toMatchObject({ type: 2, secureNote: { type: 0 } });
      expect(fixture?.response.json).toMatchObject({ type: 2, secureNote: { type: 0 } });
    }
  });

  it("classifies registration's issued credential separately from its empty mail response", () => {
    const { manifest, fixtures } = loadCorpus();
    const start = manifest.rows.find((r) => r.id === "R2-A2-04");
    const finish = manifest.rows.find((r) => r.id === "R2-A2-05");
    expect(start?.fieldClasses.response).toBe(
      "server-issued credential: 200 registration token as JSON string (`Accept: application/json`) or text/plain; no response fields: 204 empty (mail mode). R2 A.2, A.8 F-A-13/F-A-14.",
    );
    expect(finish?.fieldClasses.request).toContain(
      "server-verified secret: emailVerificationToken",
    );
    const issued = fixtures.get("F-A-13-start-offline");
    expect(issued?.response.status).toBe(200);
    expect(issued?.response.json).toBe("synthetic-registration-token");
    expect(fixtures.get("F-A-13-finish-offline")?.request.json).toMatchObject({
      emailVerificationToken: issued?.response.json,
    });
    expect(fixtures.get("F-A-14-offline")?.response).toMatchObject({
      status: 204,
      match: "empty",
      text: "",
    });
  });

  it("classifies OSV-AUTH-016 approval ciphertext separately from access-code verification", () => {
    const { manifest } = loadCorpus();
    const rows = manifest.rows.filter((r) => r.source.section === "B.3");
    expect(rows).toHaveLength(6);
    for (const row of rows) {
      expect(row.fieldClasses.response, row.id).toContain(
        "opaque auth-request ciphertext: key and masterPasswordHash when present; absent/null carries no ciphertext; masterPasswordHash is not verifier input",
      );
      expect(row.fieldClasses.response, row.id).not.toContain("server-verified");
    }
    expect(rows.find((r) => r.id === "R2-B3-03")?.fieldClasses.request).toBe(
      "opaque auth-request ciphertext: key (type-4) and masterPasswordHash (type-4 when present; absent/null skips it), not verifier input; metadata: path id, deviceIdentifier and requestApproved (bool). R2 B.3; auth field inventory.",
    );
    expect(rows.find((r) => r.id === "R2-B3-01")?.fieldClasses.request).toBe(
      "server-verified secret: accessCode; public: publicKey; metadata: email and deviceIdentifier; type ignored. R2 B.3.",
    );
    expect(rows.find((r) => r.id === "R2-B3-04")?.fieldClasses.request).toBe(
      "server-verified secret: query code; metadata: path id. R2 B.3.",
    );
    for (const id of ["R2-B3-02", "R2-B3-05", "R2-B3-06"]) {
      expect(rows.find((r) => r.id === id)?.fieldClasses.request, id).not.toContain(
        "server-verified",
      );
    }
  });

  it("pins OSV-VAULT-012 personal purge to verification fields and an empty 200", () => {
    const { manifest, fixtures } = loadCorpus();
    const row = manifest.rows.find((r) => r.id === "R2-C4-19");
    expect(row?.fieldClasses).toEqual({
      request:
        "server-verified secret: masterPasswordHash or otp (protected-action OTP); personal ownership only. R2 C.4.",
      response: "no response fields: empty 200. R2 C.4.",
    });
    expect(row?.auth).toBe("access; own account; verified secret");
    expect(row?.fixtureIds).toEqual(["R2-C4-19-example-offline"]);
    const fixture = fixtures.get("R2-C4-19-example-offline");
    expect(fixture?.request).toMatchObject({
      method: "POST",
      path: "/api/ciphers/purge",
      json: { masterPasswordHash: "synthetic-hash" },
    });
    expect(fixture?.response).toEqual({ status: 200, match: "empty", text: "" });
  });

  it("never enrolls offline examples as passing endpoint cases", () => {
    const { manifest } = loadCorpus();
    const endpointIds = new Set(CASES.map((c) => c.id));
    expect(manifest.mode).toBe("offline-only");
    for (const fixture of manifest.fixtures) expect(endpointIds.has(fixture.id)).toBe(false);
    expect(manifest.clients).toEqual([
      { id: "CHR", version: "2026.10.1" },
      { id: "LNX", version: "2026.10.2" },
      { id: "CLI", version: "2026.10.1" },
    ]);
  });

  it("pins token error and challenge casing without claiming a live exchange", () => {
    const wrong = response("F-A-02-offline");
    expect(status(400).test(wrong)).toBeUndefined();
    expect(equals("error", "").test(wrong)).toBeUndefined();
    expect(equals("error_description", "").test(wrong)).toBeUndefined();
    expect(
      equals("errorModel.message", "Username or password is incorrect. Try again").test(wrong),
    ).toBeUndefined();
    expect(response("F-A-07-invalid-offline").json).toEqual({ error: "invalid_grant" });
    const challenge = response("F-A-04-offline");
    expect(status(400).test(challenge)).toBeUndefined();
    expect(equals("TwoFactorProviders", ["0", "1"]).test(challenge)).toBeUndefined();
    expect(equals("TwoFactorProviders2.0", null).test(challenge)).toBeUndefined();
  });

  it("retains sync/folder shape projections and the 600000 PBKDF2 example", () => {
    const { fixtures } = loadCorpus();
    expect(fixtures.get("F-C-01-offline")?.response.match).toBe("projection");
    const sync = response("F-C-01-offline");
    expect(equals("object", "sync").test(sync)).toBeUndefined();
    expect(equals("profile.organizationsNew", []).test(sync)).toBeUndefined();
    expect(equals("ciphers.0.object", "cipherDetails").test(sync)).toBeUndefined();
    expect(equals("ciphers.0.attachments", null).test(sync)).toBeUndefined();
    expect(equals("folders.0.object", "folder").test(sync)).toBeUndefined();
    expect(
      equals("userDecryption.masterPasswordUnlock.kdf.iterations", 600000).test(sync),
    ).toBeUndefined();
    expect(equals("domains", null).test(response("F-C-02-offline"))).toBeUndefined();
    expect(fixtures.get("F-C-02-offline")?.request.path).toBe("/api/sync?excludeDomains=true");
    expect(
      equals("kdfIterations", 600000).test(response("prelogin-current-offline")),
    ).toBeUndefined();
  });

  it("keeps unpinned source bytes as gaps rather than inferred response fixtures", () => {
    const { manifest } = loadCorpus();
    expect(manifest.rows.filter((r) => r.gap !== null).map((r) => r.id)).toEqual([
      "R2-B1-11",
      "R2-H1-01",
      "R2-A10-passkey-options",
      "R2-guard-body",
      "R2-prelogin-decoy",
      "R2-A10-registration-clicked",
    ]);
  });
});
