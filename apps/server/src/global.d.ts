// SPDX-License-Identifier: AGPL-3.0-or-later

// Types `exports` from "cloudflare:workers" with this Worker's entry module.
declare namespace Cloudflare {
  interface GlobalProps {
    mainModule: typeof import("./index");
  }
}
