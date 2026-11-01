// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * R3 scenario 1 through the shared login screen of the browser extension and the desktop
 * app (both ship the same Angular login flow): pick "self-hosted", save the server URL,
 * enter a synthetic email and continue until the master-password step appears. Every step
 * leaves a screenshot. Selectors are user-facing (roles and visible text) wherever the UI
 * offers them, so a client upgrade that moves the flow shows up as a failed step.
 */
import type { Page } from "playwright-core";

export interface UiResult {
  steps: string[];
  savedToast: boolean;
  regionLabel: string | null;
  signInStep: boolean;
  error?: string;
}

export function firstLine(err: unknown): string {
  return String((err as Error)?.message ?? err).split("\n")[0] ?? "";
}

export async function connectViaLoginUi(
  page: Page,
  serverUrl: string,
  email: string,
  shot: (name: string) => Promise<void>,
): Promise<UiResult> {
  const result: UiResult = { steps: [], savedToast: false, regionLabel: null, signInStep: false };
  const step = async (name: string) => {
    result.steps.push(name);
    await shot(name);
  };
  try {
    const login = page.getByRole("button", { name: "Log in", exact: true });
    const email$ = page.locator("#email");
    // The extension opens on a welcome screen with a "Log in" button; desktop opens on login.
    await email$.or(login).first().waitFor({ timeout: 60_000 });
    // On a cold start the welcome screen can render before its router is ready and swallow
    // the first click (seen on a hosted runner), so retry until the email field appears.
    for (let i = 0; i < 3 && !(await email$.isVisible()); i++) {
      await login.click();
      await email$.waitFor({ timeout: 10_000 }).catch(() => {});
    }
    await email$.waitFor({ timeout: 5_000 });
    await step("01-login-screen");

    await page
      .getByRole("button", { name: /^(bitwarden\.com|bitwarden\.eu|self-hosted)$/ })
      .click();
    await page.getByRole("menuitem", { name: "self-hosted" }).click();
    const base = page.locator("#self_hosted_env_settings_form_input_base_url");
    await base.fill(serverUrl);
    await step("02-server-url-entered");

    await page.getByRole("button", { name: "Save", exact: true }).click();
    const toast = page.getByText("Environment URLs saved");
    result.savedToast = await toast
      .waitFor({ timeout: 10_000 })
      .then(() => true)
      .catch(() => false);
    const region = page.getByRole("button", { name: "self-hosted", exact: true });
    await region.waitFor({ timeout: 10_000 });
    result.regionLabel = (await region.textContent())?.trim() ?? null;
    await step("03-server-url-saved");

    await email$.fill(email);
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await page.locator("#masterPassword").waitFor({ state: "visible", timeout: 30_000 });
    result.signInStep = true;
    await step("04-sign-in-step");
  } catch (err) {
    result.error = firstLine(err);
    await step("99-failure").catch(() => {});
  }
  return result;
}
