// SPDX-License-Identifier: AGPL-3.0-or-later
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineProject } from "vitest/config";

export default defineProject({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
    }),
  ],
  test: {
    name: "server",
    include: ["test/**/*.test.ts"],
    testTimeout: 15_000,
  },
});
