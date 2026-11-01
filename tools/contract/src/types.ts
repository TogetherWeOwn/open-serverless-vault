// SPDX-License-Identifier: AGPL-3.0-or-later
import type { ProfileName } from "./profiles.ts";

/** One HTTP exchange as the runner saw it. Header names are lowercased. */
export interface Captured {
  status: number;
  headers: Record<string, string>;
  /** Raw body text (empty for HEAD and bodiless responses). */
  text: string;
  /** Parsed JSON body, or `undefined` when the body is not JSON. */
  json: unknown;
}

export interface CaseRequest {
  method: "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS";
  /** Path below the profile's base path, starting with `/`. */
  path: string;
  /** Resolve `path` against the origin, skipping the profile's base path. */
  fromOrigin?: boolean;
  headers?: Record<string, string>;
  /** JSON body; sent with `Content-Type: application/json`. */
  json?: unknown;
}

/** A check returns a failure message, or `undefined` when it passes. */
export interface Check {
  name: string;
  test: (res: Captured) => string | undefined;
}

/** How the differential run compares this case. */
export interface Compare {
  /**
   * `json`: normalized JSON bodies must be equal. `text`: normalized text must be equal.
   * `none`: the body is not compared (our own HTML pages, for example), only status and
   * the listed headers.
   */
  body: "json" | "text" | "none";
  /** Response headers compared after normalization. `content-type` is always compared. */
  headers?: string[];
  /** JSON paths (`a.b.c`) whose values are compared by type only, not by value. */
  typeOnly?: string[];
}

export interface ContractCase {
  /** Unique case id: the R2 fixture id, plus a suffix when one fixture yields several cases. */
  id: string;
  /** Where the expectation comes from (the R2 fixture or section). */
  source: string;
  /** Parity-matrix feature ids this case covers. Empty only for cross-cutting cases. */
  features: string[];
  title: string;
  profile: ProfileName;
  request: CaseRequest;
  checks: Check[];
  compare: Compare;
}

/** A recorded, accepted difference from the oracle (`DV-n`). */
export interface Deviation {
  id: `DV-${number}`;
  /** Case id the deviation applies to. */
  case: string;
  /**
   * What differs: `status`, `header:<name>`, `body` or a JSON path in the body
   * (`body.server.name`). Check names may be listed too (`check:<name>`).
   */
  where: string[];
  reason: string;
  /** Who accepted it and where the decision lives (no internal card ids on GitHub). */
  decision: string;
}

/** A case OSV does not serve yet. The check run expects it to fail. */
export interface Pending {
  case: string;
  reason: string;
}
