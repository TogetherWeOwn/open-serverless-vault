// SPDX-License-Identifier: AGPL-3.0-or-later
import type { ReportServices } from "./report-evaluation.ts";

export const ESTIMATOR_ID = "zxcvbn-4.4.2-empty-context-v1" as const;
export type OfflineEstimator = Pick<ReportServices, "estimatorId" | "estimateScore">;

/** Result containment seam, also used for explicitly labelled fault-injection tests. */
export function estimatorBoundary(callable: unknown): OfflineEstimator {
  return {
    estimatorId: ESTIMATOR_ID,
    estimateScore(password: string): number | undefined {
      if (
        typeof password !== "string" ||
        password.length < 1 ||
        password.length > 100 ||
        /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(password)
      )
        return undefined;
      try {
        if (typeof callable !== "function") return undefined;
        const result: unknown = callable(password, []);
        if (result === null || typeof result !== "object") return undefined;
        const score: unknown = (result as { score?: unknown }).score;
        return typeof score === "number" && Number.isInteger(score) && score >= 0 && score <= 4
          ? score
          : undefined;
      } catch {
        return undefined;
      }
    },
  };
}

/** Explicit, tooling-only loading. No import or activation in the injected evaluator. */
export async function loadOfflineEstimator(): Promise<OfflineEstimator> {
  try {
    const loaded = await import("zxcvbn");
    return estimatorBoundary(loaded.default);
  } catch {
    return estimatorBoundary(undefined);
  }
}
