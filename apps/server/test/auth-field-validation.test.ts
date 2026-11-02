// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Unit tests for the personal route×field class inventory (A3 §10.5,
 * AN-ZK-06) and the KEY-07 key-modifying route list.
 *
 * Completeness is generated from the served router table: any write route
 * the Worker serves but the inventory does not declare fails here, so a new
 * route can never silently skip validation. The dispatcher half pins the
 * per-class rejects; route cards map a non-null violation to a 400 that
 * builds no batch and writes nothing.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app";
import {
  DEFERRED_ROUTES,
  FIELD_INVENTORY,
  KEY_MODIFYING_ROUTES,
  validateRouteFields,
} from "../src/auth/field-validation";

const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE", "ALL"]);
const servedKeys = () => createApp().routes.map((r) => `${r.method} ${r.path}`);
const servedWriteKeys = () =>
  servedKeys().filter((k) => WRITE_METHODS.has(k.split(" ", 1)[0] ?? ""));

function bytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

function b64(data: Uint8Array): string {
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary);
}

const sym = () => `2.${b64(bytes(16))}|${b64(bytes(16))}|${b64(bytes(32))}`;
const share4 = () => `4.${b64(bytes(256))}`;
const share3 = () => `3.${b64(bytes(256))}`;

describe("inventory completeness (AN-ZK-06)", () => {
  it("declares every served write route, generated from the router table", () => {
    const writes = servedWriteKeys();
    expect(writes.length).toBeGreaterThan(0);
    for (const k of writes) {
      expect(k in FIELD_INVENTORY, `served write route without field classes: ${k}`).toBe(true);
    }
  });

  it("keeps deferred (M3/M4) routes named, unserved and unvalidated", () => {
    const served = new Set(servedKeys());
    expect(Object.keys(DEFERRED_ROUTES).length).toBeGreaterThan(0);
    for (const [route, owner] of Object.entries(DEFERRED_ROUTES)) {
      expect(served.has(route), `deferred route already served: ${route}`).toBe(false);
      expect(route in FIELD_INVENTORY, `deferred route validated early: ${route}`).toBe(false);
      expect(owner.length, `deferred route without an owning card: ${route}`).toBeGreaterThan(0);
    }
  });

  it("declares a class or a named pass-through for every inventoried entry", () => {
    for (const [route, spec] of Object.entries(FIELD_INVENTORY)) {
      for (const [path, reason] of Object.entries(spec.passthrough)) {
        expect(path.length, `${route}: empty passthrough path`).toBeGreaterThan(0);
        expect(reason.length, `${route}: unnamed passthrough ${path}`).toBeGreaterThan(0);
      }
      expect(spec.note.length, `${route}: missing inventory note`).toBeGreaterThan(0);
    }
  });
});

describe("KEY-07 key-modifying routes", () => {
  it("pins the exact set: only these routes may touch key material", () => {
    expect(Object.keys(KEY_MODIFYING_ROUTES).sort()).toEqual(
      [
        "POST /api/accounts/email",
        "POST /api/accounts/key-management/rotate-user-account-keys",
        "POST /api/accounts/key-management/user-key-id",
        "POST /api/accounts/keys",
        "POST /api/accounts/kdf",
        "POST /api/accounts/password",
        "POST /api/accounts/set-password",
        "POST /api/accounts/verify-password",
        "POST /identity/accounts/register/finish",
      ].sort(),
    );
  });

  it("inventories every key-modifying route with a reason", () => {
    for (const [route, reason] of Object.entries(KEY_MODIFYING_ROUTES)) {
      expect(route in FIELD_INVENTORY, `key-modifying route uninventoried: ${route}`).toBe(true);
      expect(reason.length, `key-modifying route without reason: ${route}`).toBeGreaterThan(0);
    }
  });
});

describe("dispatcher", () => {
  let goodSpki: string;

  beforeAll(async () => {
    const key = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    // The worker SubtleCrypto types return a union here (unlike the DOM's
    // per-format overloads); "spki" always yields bytes.
    goodSpki = b64(
      new Uint8Array((await crypto.subtle.exportKey("spki", key.publicKey)) as ArrayBuffer),
    );
  });

  it("fails closed on undeclared routes", () => {
    const v = validateRouteFields("POST /api/ciphers/nope", {});
    expect(v).not.toBeNull();
    expect(v?.path).toBe("(route)");
    expect(v?.route).toBe("POST /api/ciphers/nope");
  });

  it("accepts absent and nullable fields, and clean bodies", () => {
    expect(validateRouteFields("POST /api/ciphers", {})).toBeNull();
    expect(validateRouteFields("POST /api/ciphers", { name: null, login: null })).toBeNull();
    expect(
      validateRouteFields("POST /api/ciphers", {
        name: sym(),
        key: sym(),
        login: { username: sym(), password: sym(), uris: [{ uri: sym() }] },
        card: { number: sym(), code: sym() },
        fields: [{ name: sym(), value: sym(), type: 0, linkedId: 100 }],
        passwordHistory: [{ password: sym(), lastUsedDate: "2026-01-01T00:00:00Z" }],
        attachments2: [{ fileName: sym(), key: sym() }],
      }),
    ).toBeNull();
  });

  it("rejects each EncString family at its path", () => {
    expect(validateRouteFields("POST /api/ciphers", { name: "0.bad" })?.path).toBe("name");
    expect(
      validateRouteFields("POST /api/ciphers", { login: { password: "no-header" } })?.path,
    ).toBe("login.password");
    expect(validateRouteFields("POST /api/ciphers", { key: "3.short" })?.path).toBe("key");
    expect(validateRouteFields("POST /api/ciphers", { name: 42 })?.path).toBe("name");
    expect(validateRouteFields("POST /api/ciphers", { login: "junk" })?.path).toBe("login");
    expect(validateRouteFields("POST /api/ciphers", { fields: [{ value: "junk" }] })?.path).toBe(
      "fields.0.value",
    );
  });

  it("rejects nested values for scalar terminals, including empty ones (OSV-VAULT-008)", () => {
    const route = "POST /api/folders";
    expect(validateRouteFields(route, { name: {} })?.path).toBe("name");
    expect(validateRouteFields(route, { name: [] })?.path).toBe("name");
    expect(validateRouteFields(route, { name: { nested: sym() } })?.path).toBe("name");
    expect(validateRouteFields(route, { name: [sym()] })?.path).toBe("name");
    expect(validateRouteFields(route, { name: sym() })).toBeNull();
  });

  it("keeps the intentional cipher subtree terminals (OSV-VAULT-001, OSV-VAULT-004)", () => {
    const route = "POST /api/ciphers";
    expect(validateRouteFields(route, { card: { number: sym(), code: sym() } })).toBeNull();
    expect(validateRouteFields(route, { fields: [] })).toBeNull();
    expect(validateRouteFields(route, { card: {} })).toBeNull();
    // Bare non-objects at the subtree root hold no EncString material, so
    // they violate instead of passing vacuously (numbers/booleans beneath
    // the root stay structural: `type: 0` above passes).
    expect(validateRouteFields(route, { card: 42 })?.path).toBe("card");
    expect(validateRouteFields(route, { fields: true })?.path).toBe("fields");
    expect(validateRouteFields(route, { card: "junk" })?.path).toBe("card");
    expect(validateRouteFields(route, { card: { number: "junk" } })?.path).toBe("card.number");
    expect(
      validateRouteFields(route, { fields: [{ name: sym(), value: "junk", type: 0 }] })?.path,
    ).toBe("fields.0.value");
  });

  it("classes each rotation grant keyEncrypted as key-sharing (OSV-CRYPTO-008)", () => {
    const route = "POST /api/accounts/key-management/rotate-user-account-keys";
    expect(
      validateRouteFields(route, {
        accountUnlockData: { emergencyAccessUnlockData: { grant1: { keyEncrypted: share4() } } },
      }),
    ).toBeNull();
    expect(
      validateRouteFields(route, {
        accountUnlockData: { emergencyAccessUnlockData: { grant1: { keyEncrypted: share3() } } },
      }),
    ).toBeNull();
    expect(
      validateRouteFields(route, {
        accountUnlockData: { emergencyAccessUnlockData: { grant1: { keyEncrypted: sym() } } },
      })?.path,
    ).toBe("accountUnlockData.emergencyAccessUnlockData.grant1.keyEncrypted");
  });

  it("fans wildcards out over arrays and objects", () => {
    expect(
      validateRouteFields("POST /api/ciphers/import", {
        ciphers: [{ name: sym() }, { name: "junk" }],
        folders: [{ name: sym() }],
      })?.path,
    ).toBe("ciphers.1.name");
    expect(
      validateRouteFields("POST /api/ciphers/import", {
        ciphers: { a: { name: "junk" } },
      })?.path,
    ).toBe("ciphers.a.name");
  });

  it("validates nested R-3 bodies and key-sharing members", () => {
    const route = "POST /identity/accounts/register/finish";
    expect(
      validateRouteFields(route, {
        masterPasswordUnlock: { masterKeyWrappedUserKey: sym() },
        userAsymmetricKeys: { encryptedPrivateKey: sym(), publicKey: goodSpki },
      }),
    ).toBeNull();
    expect(
      validateRouteFields(route, {
        masterPasswordUnlock: { masterKeyWrappedUserKey: "junk" },
      })?.path,
    ).toBe("masterPasswordUnlock.masterKeyWrappedUserKey");
    expect(validateRouteFields(route, { keys: { publicKey: "junk" } })?.path).toBe(
      "keys.publicKey",
    );
    const rotate = "POST /api/accounts/key-management/rotate-user-account-keys";
    expect(
      validateRouteFields(rotate, {
        accountKeys: { userKeyEncryptedAccountPrivateKey: sym(), accountPublicKey: goodSpki },
      }),
    ).toBeNull();
    expect(validateRouteFields(rotate, { accountKeys: { accountPublicKey: "junk" } })?.path).toBe(
      "accountKeys.accountPublicKey",
    );
  });

  it("holds auth-request approval fields to 4.-only", () => {
    const route = "PUT /api/auth-requests/{id}";
    expect(validateRouteFields(route, { key: share4() })).toBeNull();
    expect(validateRouteFields(route, { key: `3.${b64(bytes(256))}` })?.path).toBe("key");
    expect(validateRouteFields(route, {})).toBeNull();
  });

  it("passes declared pass-throughs through unchecked", () => {
    expect(
      validateRouteFields("PUT /api/devices/identifier/{id}/token", {
        pushToken: "opaque-device-token!!",
      }),
    ).toBeNull();
    expect(
      validateRouteFields("POST /api/accounts/verify-password", {
        masterPasswordHash: "not-an-encstring",
      }),
    ).toBeNull();
    expect(
      validateRouteFields("POST /api/accounts/key-management/user-key-id", {
        userKeyId: "opaque-id",
      }),
    ).toBeNull();
  });

  it("returns the route/path/reason contract the route 400 switches on", () => {
    // Route cards map a non-null violation to a 400 that builds no batch and
    // writes nothing; this pins the violation shape they switch on.
    const v = validateRouteFields("POST /api/ciphers", { name: "junk" });
    expect(v).toEqual({
      route: "POST /api/ciphers",
      path: "name",
      reason: expect.stringMatching(/.+/),
    });
  });
});
