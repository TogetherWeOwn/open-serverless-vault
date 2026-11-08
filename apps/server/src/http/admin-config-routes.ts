// SPDX-License-Identifier: AGPL-3.0-or-later
/** Typed config route wiring only; auth admits and the service orchestrates. */
import type { Handler } from "hono";
import { admitConfigSection } from "../auth/admin-config-flows";
import type { AdminSite } from "../auth/admin-flows";
import { adminHeaders } from "../auth/admin-guard";
import type { Env } from "../env";
import { readAdminSection, resetAdminSection, saveAdminSection } from "../services/admin-config";
import type { GuardedEnv } from "./router";

export function adminConfigHandlers(
  site: (env: Env) => AdminSite | null,
): Record<string, Handler<GuardedEnv>> {
  const handler =
    (mode: "read" | "save" | "reset"): Handler<GuardedEnv> =>
    async (c) => {
      const admitted = await admitConfigSection(c, c.env, site(c.env), mode !== "read");
      if (admitted instanceof Response) return admitted;
      const { context, section, input } = admitted;
      const result =
        mode === "read"
          ? await readAdminSection(c.env, section, context.nowUs)
          : await (mode === "save" ? saveAdminSection : resetAdminSection)(
              c.env,
              context,
              section,
              input,
            );
      const headers = { ...adminHeaders(), "X-Content-Type-Options": "nosniff" };
      return result.ok
        ? c.json(result.value, 200, headers)
        : c.json(result.body, result.status, headers);
    };
  return {
    "GET /admin/api/config/sections/:section": handler("read"),
    "PUT /admin/api/config/sections/:section": handler("save"),
    "POST /admin/api/config/sections/:section/reset": handler("reset"),
  };
}
