// SPDX-License-Identifier: AGPL-3.0-or-later
import type { Env as WorkerEnv } from "./env";

// Types `exports` from "cloudflare:workers" with this Worker's entry module,
// and the `cloudflare:test` bindings object with this Worker's bindings.
declare global {
  namespace Cloudflare {
    interface GlobalProps {
      mainModule: typeof import("./index");
    }
    interface Env extends WorkerEnv {}
  }
}
