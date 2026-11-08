// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Offline scenario specifications for the organization lab scenarios ORG-11 (lifecycle
 * matrix) and ORG-12 (removed-member residual), and the KV-06-ORG fingerprint golden
 * scaffold. This file is data and a fixture-integrity checker only. It runs no client, no
 * server, no oracle and no cryptography, and it holds no golden values. Nothing here is a
 * transcript or a pass: every scenario stays "specified" until a live lab run records
 * evidence, and the numbered acceptance criteria stay open on the full lab work.
 */

/** A source reference: document name, approved revision, section. No tracker ids or URLs. */
export interface SourceRef {
  doc: "m2-spec" | "org-crypto-review" | "research";
  revision: string;
  section: string;
}

const M2 = "232e1a43-740c-4ac4-852e-437893892e8b";
const CRYPTO = "e396a06b-1a6b-4204-905b-c38bd1a65ab3";
const R2 = "14f9f3cd-d283-46bb-90bc-05cd865cb313";
const SOURCE_REVISIONS: Record<SourceRef["doc"], string> = {
  "m2-spec": M2,
  "org-crypto-review": CRYPTO,
  research: R2,
};

const ref = (doc: SourceRef["doc"], section: string): SourceRef => ({
  doc,
  revision: SOURCE_REVISIONS[doc],
  section,
});

export type OpenInput = "Q8" | "Q11" | "OQ-17" | "Q13";

export interface LifecycleRow {
  id: string;
  event: string;
  userKey: string;
  orgAkeys: string;
  resetPasswordKeys: string;
  eaGrants: string;
  meaning: string;
  /** Observations a live run must make. Specified, never executed here. */
  assertions: string[];
  blockedBy: OpenInput[];
  source: SourceRef[];
}

export interface Org11 {
  id: "ORG-11";
  status: "specified";
  closesOnlyWith: OpenInput[];
  /** Weaker-case assumptions in force until the open inputs have lab answers. */
  assumptions: string[];
  rows: LifecycleRow[];
  rotation: {
    orgCipherInBodyRefusedWhole: boolean;
    nothingWrittenOnRefusal: boolean;
    supersetCheckRequiresOrgCiphers: boolean;
    assertions: string[];
    source: SourceRef[];
  };
  /** Routes that must not exist in the baseline. */
  absentRoutes: { name: string; assertion: string; source: SourceRef[] }[];
  /** Acceptance criteria this fixture does not discharge. */
  notDischarged: string[];
}

export interface Org12 {
  id: "ORG-12";
  status: "specified";
  halves: {
    id: "server-deny" | "kept-key-decrypts";
    assertions: string[];
    source: SourceRef[];
  }[];
  /** Every org route class the server-deny half must cover. */
  routeClasses: string[];
  denyFrom: "next-primary-read";
  /** The synthetic ex-member holds the private keys in the harness. */
  ciphertextCases: { id: string; description: string }[];
  forbiddenClaims: string[];
  notDischarged: string[];
}

export interface FingerprintContext {
  id: "confirm/member-public-key" | "enrol/org-public-key";
  keyMaterial: string;
  /** PRK is stated by the approved review; `info` is deliberately unpinned. */
  prk: string;
  derivationInfo: null;
  goldenPhrase: null;
  source: SourceRef[];
}

export interface CaptureSlot {
  pin: null;
  artifact: null;
  evidence: null;
}

export interface Kv06Org {
  id: "KV-06-ORG";
  status: "scaffold-no-values";
  contexts: FingerprintContext[];
  clientCapture: CaptureSlot;
  independentImplementation: CaptureSlot;
  mismatchPlan: { id: string; description: string }[];
  claims: { ownership: "none"; strength: "none" };
  notes: string[];
  requiredEvidence: string[];
  source: SourceRef[];
}

const LIFE = ref("org-crypto-review", "C6 lifecycle table");
const C6A = ref("org-crypto-review", "C6-A");
const C6B = ref("org-crypto-review", "C6-B");
const T9 = ref("org-crypto-review", "section 9 test plan ORG-11");

export const ORG_11: Org11 = {
  id: "ORG-11",
  status: "specified",
  closesOnlyWith: ["Q8", "Q11", "OQ-17"],
  assumptions: [
    "No org-key rotation exists in the pinned flows (source-inspected position, unverified until Q8 has a lab answer).",
    "User-key rotation re-wraps cipher.key rather than regenerating it (weaker case, until Q11 has a lab answer): an old user-key holder keeps per-item keys.",
    "Attachment key handling under rotation is unproved until OQ-17 has a lab answer; the attachment row stays pending.",
  ],
  rows: [
    {
      id: "password-change",
      event: "Password change",
      userKey: "same, re-wrapped",
      orgAkeys: "valid",
      resetPasswordKeys: "valid",
      eaGrants: "valid",
      meaning: "No change to org access. Not a compromise-recovery step.",
      assertions: [
        "A second unmodified client still decrypts org items after the change.",
        "Harness: every member akey still unwraps to the same 64-byte org key.",
      ],
      blockedBy: [],
      source: [LIFE, T9],
    },
    {
      id: "kdf-change",
      event: "KDF change",
      userKey: "same, re-wrapped",
      orgAkeys: "valid",
      resetPasswordKeys: "valid",
      eaGrants: "valid",
      meaning: "No change to org access; atomic with the re-wrap.",
      assertions: [
        "Org decryption still works in an official client under the new KDF settings.",
        "Harness: reset_password_key still unwraps to the member's actual user key.",
      ],
      blockedBy: [],
      source: [LIFE, T9],
    },
    {
      id: "email-change",
      event: "Email change",
      userKey: "same, re-wrapped (new salt)",
      orgAkeys: "valid",
      resetPasswordKeys: "valid",
      eaGrants: "valid",
      meaning:
        "No change to keys. If a fingerprint context uses email as material, phrases change: re-verification, not breakage.",
      assertions: [
        "Org decryption still works in an official client after the change.",
        "Record whether any fingerprint phrase shown by the pinned client changes (feeds KV-06-ORG info material).",
      ],
      blockedBy: [],
      source: [LIFE, T9],
    },
    {
      id: "user-key-rotation",
      event: "User-key rotation",
      userKey: "new",
      orgAkeys: "still valid (private key unchanged, only re-wrapped)",
      resetPasswordKeys: "re-issued for the new user key (superset rule)",
      eaGrants: "re-issued (superset rule)",
      meaning:
        "Rotation does not evict an old-user-key holder from any org. Rotation is not org compromise recovery in V1.",
      assertions: [
        "Org decryption still works in an official client after rotation.",
        "Harness: an old-user-key holder still reaches every org key (documented residual, asserted not hidden).",
        "Record whether cipher.key is regenerated or only re-wrapped (Q11); until recorded assume re-wrap only.",
        "Record whether any pinned flow rotates an org key (Q8); until recorded assume none.",
        "Attachment row: record whether user-key-direct attachment keys are re-wrapped (OQ-17); pending.",
      ],
      blockedBy: ["Q8", "Q11", "OQ-17"],
      source: [LIFE, C6B],
    },
    {
      id: "admin-recovery",
      event: "Admin account recovery",
      userKey: "same",
      orgAkeys: "valid",
      resetPasswordKeys: "valid (all orgs)",
      eaGrants: "valid",
      meaning: "The recovering admin now also holds the user key.",
      assertions: [
        "Member org access is unchanged after recovery.",
        "Harness: the recovered user key equals the member's original user key.",
      ],
      blockedBy: [],
      source: [LIFE],
    },
    {
      id: "emergency-takeover",
      event: "Emergency-access takeover",
      userKey: "same",
      orgAkeys: "valid in orgs the grantor remains in (Owner orgs)",
      resetPasswordKeys:
        "kept for Owner-org enrolments; deleted for the other memberships the takeover removes the grantor from",
      eaGrants: "the used grant stays in state 4 (S1 section 8.4)",
      meaning:
        "The grantee holds the grantor's user key: a capability delegation of the grantor's org keys if the grantee can obtain the akey ciphertexts.",
      assertions: [
        "Owner-org enrolment (reset key) survives the takeover.",
        "Reset keys for every other membership are deleted along with the membership.",
        "The server serves the grantee only the personal vault, never org data.",
        "Record the same retained org-key capability for an EA View grant: View releases the same user key if akey ciphertexts are obtained.",
      ],
      blockedBy: [],
      source: [LIFE, T9],
    },
    {
      id: "member-revoke",
      event: "Member revoke",
      userKey: "n/a",
      orgAkeys: "row kept, server access ends",
      resetPasswordKeys: "row kept, unusable until restore",
      eaGrants: "n/a",
      meaning: "Cryptographic access unchanged: the kept org key decrypts kept ciphertext.",
      assertions: ["Server access ends at the next primary read (see ORG-12)."],
      blockedBy: [],
      source: [LIFE],
    },
    {
      id: "member-remove-leave",
      event: "Member remove / leave",
      userKey: "n/a",
      orgAkeys: "row deleted",
      resetPasswordKeys: "row deleted",
      eaGrants: "n/a",
      meaning:
        "Same cryptographic residual as revoke; deletion is bookkeeping, not erasure of knowledge.",
      assertions: ["Both rows are absent server-side after remove and after leave."],
      blockedBy: [],
      source: [LIFE],
    },
    {
      id: "org-delete",
      event: "Org delete",
      userKey: "n/a",
      orgAkeys: "all rows deleted",
      resetPasswordKeys: "all rows deleted",
      eaGrants: "n/a",
      meaning: "Server-side gone; exported or kept ciphertext still decrypts for ex-members.",
      assertions: [
        "Server holds no org rows after delete.",
        "Harness: previously exported ciphertext still decrypts with the kept org key.",
      ],
      blockedBy: [],
      source: [LIFE],
    },
  ],
  rotation: {
    orgCipherInBodyRefusedWhole: true,
    nothingWrittenOnRefusal: true,
    supersetCheckRequiresOrgCiphers: false,
    assertions: [
      "A rotation body whose cipher set names any org cipher id is refused as a whole.",
      "After the refusal nothing is written: user key, personal ciphers, folders, sends, reset keys and EA grants are unchanged.",
      "A valid rotation body listing personal ciphers only is accepted: the superset check does not require org ciphers.",
    ],
    source: [C6A, T9],
  },
  absentRoutes: [
    {
      name: "regenerate-keys",
      assertion:
        "The route is absent, not half-enabled: no handler answers and no partial effect is possible.",
      source: [LIFE],
    },
  ],
  notDischarged: [
    "Live acceptance: nothing here runs a client or a server.",
    "AC-8 differential and AC-11 lab unlock.",
    "Closing the numbered lab card: Q8, Q11 and the OQ-17 attachment row are open.",
  ],
};

export const ORG_12: Org12 = {
  id: "ORG-12",
  status: "specified",
  denyFrom: "next-primary-read",
  routeClasses: [
    "org ciphers",
    "collections",
    "org keys",
    "events",
    "member lists",
    "sync (returns no org data)",
    "in-flight guarded writes (abort)",
  ],
  halves: [
    {
      id: "server-deny",
      assertions: [
        "From the removed or revoked member's next request, which hits the primary read, every route class is denied.",
        "Denial does not wait for token expiry.",
        "Every served org route is exercised, not a sample; the route list is taken from the route inventory at run time.",
      ],
      source: [ref("m2-spec", "AC-4"), ref("org-crypto-review", "section 9 test plan ORG-12")],
    },
    {
      id: "kept-key-decrypts",
      assertions: [
        "The synthetic ex-member's kept org key decrypts a previously exported org ciphertext, in the harness.",
        "The same key decrypts org ciphertext created after removal, once the ex-member has obtained it by other means, in the harness.",
        "Obtaining the later ciphertext is a harness step; the server never serves it to the ex-member.",
      ],
      source: [
        ref("org-crypto-review", "C7-B"),
        ref("org-crypto-review", "section 9 test plan ORG-12"),
      ],
    },
  ],
  ciphertextCases: [
    { id: "previously-exported", description: "Org ciphertext exported before removal." },
    {
      id: "created-after-removal-later-obtained",
      description:
        "Org ciphertext created after removal and obtained out of band by the ex-member.",
    },
  ],
  forbiddenClaims: [
    "Removal erases the member's knowledge or access to anything already copied.",
    "Removal rotates, changes or re-keys the organization key.",
    "A rotate-the-key remedy exists; the baseline remedy is migration to a new organization.",
    "Collection permissions are cryptographic separation between collections.",
  ],
  notDischarged: [
    "Live acceptance: nothing here runs a client, a server or a harness decrypt.",
    "AC-4 evidence: it needs the recorded lab transcript.",
  ],
};

export const KV_06_ORG: Kv06Org = {
  id: "KV-06-ORG",
  status: "scaffold-no-values",
  contexts: [
    {
      id: "confirm/member-public-key",
      keyMaterial: "A member public key, as shown at member confirm.",
      prk: "SHA-256 of the SPKI encoding (per the approved review)",
      derivationInfo: null,
      goldenPhrase: null,
      source: [ref("org-crypto-review", "C2-C"), ref("m2-spec", "section 4.3 card 17")],
    },
    {
      id: "enrol/org-public-key",
      keyMaterial: "An org public key, as shown at recovery enrolment.",
      prk: "SHA-256 of the SPKI encoding (per the approved review)",
      derivationInfo: null,
      goldenPhrase: null,
      source: [ref("org-crypto-review", "C4-F2"), ref("m2-spec", "section 4.3 card 17")],
    },
  ],
  clientCapture: { pin: null, artifact: null, evidence: null },
  independentImplementation: { pin: null, artifact: null, evidence: null },
  mismatchPlan: [
    {
      id: "one-word-differs",
      description:
        "A phrase differing from the captured golden in exactly one word is reported as a mismatch by the comparison.",
    },
    {
      id: "wrong-context",
      description:
        "Reject evidence labelled for the other context; derive and compare bytes only after captures pin each context's material. Do not assume unproved context info is distinct.",
    },
    {
      id: "client-vs-independent",
      description:
        "Any disagreement between the pinned-client capture and the independent implementation blocks the golden.",
    },
  ],
  claims: { ownership: "none", strength: "none" },
  notes: [
    "Derivation info material (user id or email) is open and is pinned only by unmodified-client capture.",
    "No claim that a matching phrase proves key ownership or that the server verified a wrap.",
    "No numeric strength claim while the exact phrase entropy is open (Q13).",
    "Values need a real unlock in a live lab run; none are produced or fabricated here.",
  ],
  requiredEvidence: [
    "Per confirm and enrol context: unmodified client release/version and artifact digest, oracle pin and sanitized synthetic capture artifact plus evidence link.",
    "Per context: exact SPKI bytes, observed identity material (user id or email remains unresolved), phrase and capture location; no SDK vector values.",
    "Per context: second implementation identity/version and artifact digest, same inputs, reproduction artifact and evidence link; no new implementation in this subset.",
    "Per context: byte-identical phrase agreement and a one-word mismatch visibly rejected in the future card-16 UI test; no ownership or numeric strength claim.",
    "Real-unlock/capture authorization and G-C1 before any values are filled; Q13 before any numeric strength claim.",
  ],
  source: [
    ref("org-crypto-review", "section 9 test plan KV-06-ORG"),
    ref("m2-spec", "section 4.3 card 17"),
  ],
};

const TRACKER_ID = /\bTWO-\d+|https?:\/\/|\/TWO\//;

/** Fixture integrity only. An empty array means the fixtures are well formed. */
export function checkOrgScenarios(
  org11: Org11 = ORG_11,
  org12: Org12 = ORG_12,
  kv: Kv06Org = KV_06_ORG,
): string[] {
  const p: string[] = [];
  const refs: SourceRef[] = [
    ...org11.rows.flatMap((r) => r.source),
    ...org11.rotation.source,
    ...org11.absentRoutes.flatMap((r) => r.source),
    ...org12.halves.flatMap((h) => h.source),
    ...kv.contexts.flatMap((c) => c.source),
    ...kv.source,
  ];
  for (const r of refs) {
    if (r.revision !== SOURCE_REVISIONS[r.doc])
      p.push(`incorrect revision for ${r.doc} ${r.section}`);
    if (!r.section) p.push(`empty section for ${r.doc}`);
  }
  if (org11.status !== "specified") p.push("ORG-11 is not merely specified");
  if (org12.status !== "specified") p.push("ORG-12 is not merely specified");
  for (const q of ["Q8", "Q11", "OQ-17"] as const) {
    if (!org11.closesOnlyWith.includes(q)) p.push(`ORG-11 does not list ${q} as closing input`);
  }
  const need = [
    "password-change",
    "kdf-change",
    "email-change",
    "user-key-rotation",
    "admin-recovery",
    "emergency-takeover",
    "member-revoke",
    "member-remove-leave",
    "org-delete",
  ];
  for (const id of need)
    if (!org11.rows.some((r) => r.id === id)) p.push(`ORG-11 row missing: ${id}`);
  for (const r of org11.rows)
    if (r.assertions.length === 0) p.push(`ORG-11 row without assertions: ${r.id}`);
  if (!org11.rotation.orgCipherInBodyRefusedWhole || !org11.rotation.nothingWrittenOnRefusal) {
    p.push("rotation must refuse an org cipher id whole and write nothing");
  }
  if (org11.rotation.supersetCheckRequiresOrgCiphers)
    p.push("superset check must not require org ciphers");
  if (!org11.absentRoutes.some((r) => r.name === "regenerate-keys"))
    p.push("regenerate-keys absence missing");
  if (org12.denyFrom !== "next-primary-read")
    p.push("ORG-12 deny point is not the next primary read");
  for (const id of ["server-deny", "kept-key-decrypts"]) {
    if (!org12.halves.some((h) => h.id === id)) p.push(`ORG-12 half missing: ${id}`);
  }
  for (const id of ["previously-exported", "created-after-removal-later-obtained"]) {
    if (!org12.ciphertextCases.some((c) => c.id === id)) p.push(`ORG-12 case missing: ${id}`);
  }
  if (org12.forbiddenClaims.length === 0) p.push("ORG-12 lists no forbidden claims");
  const ids = kv.contexts.map((c) => c.id).sort();
  if (ids.join("|") !== "confirm/member-public-key|enrol/org-public-key")
    p.push("KV-06-ORG contexts wrong");
  for (const c of kv.contexts) {
    if (c.derivationInfo !== null) p.push(`${c.id}: derivation info must be null`);
    if (c.goldenPhrase !== null) p.push(`${c.id}: golden phrase must be null`);
  }
  for (const [n, s] of [
    ["clientCapture", kv.clientCapture],
    ["independentImplementation", kv.independentImplementation],
  ] as const) {
    if (s.pin !== null || s.artifact !== null || s.evidence !== null)
      p.push(`KV-06-ORG ${n} slot is filled`);
  }
  if (kv.mismatchPlan.length === 0) p.push("KV-06-ORG has no mismatch plan");
  if (kv.claims.ownership !== "none" || kv.claims.strength !== "none")
    p.push("KV-06-ORG makes a claim");
  if (TRACKER_ID.test(JSON.stringify({ org11, org12, kv })))
    p.push("tracker id or URL in fixture text");
  return p;
}
