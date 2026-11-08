# Offline admin-authentication invariant

The AC-A3 checks extend `apps/server/test/route-inventory.test.ts`. They change
no runtime route, guard or setting. The existing `arch-lints` job runs that file;
`unit` and `builder-independence` also include it. No additional CI job or ruleset
is needed.

## Current source inventory

Source of truth: `src/http/admin-routes.ts`, `src/http/route-inventory.ts`,
`src/http/router.ts`, `src/http/admission.ts` and `src/auth/admin-flows.ts`
(all paths below are relative to `apps/server/`).

- Bootstrap: `GET /admin/setup`, `POST /admin/setup`. Public admission; setup
  state and setup-token checks remain with the handlers.
- Login: `GET /admin/login`, `POST /admin/api/login`. Public admission;
  establishes, rather than requires, an admin session.
- Static assets: `GET /admin/app.js`, `GET /admin/styles.css`. Public admission;
  no admin operation.
- Concealed setup: `ALL /admin/setup/*`, `PUT /admin/setup`, `PATCH /admin/setup`,
  `DELETE /admin/setup`, `OPTIONS /admin/setup`. Public admission; handler returns
  the concealed setup response.
- Protected operations: `GET /admin`, `GET /admin/api/session`,
  `POST /admin/api/session/keepalive`, `POST /admin/api/signout`,
  `GET /admin/api/diagnostics`. The `admin` admission class verifies the cookie
  session; handlers also recheck session state.

The test independently records the public categories, requires the remaining
admin entries to have the `admin` class, and compares them with the handler map.
It pins the five current operations and requires strict inventory completeness.
Removing all routes, relabeling an operation as public, or silently expanding the
public exemption is not a successful empty scan. New admin entry points require
an explicit classification/coverage update.

## Current configuration and prefix coverage

`src/services/config.ts` resolves defaults < `config_overrides` < Worker vars for
`DOMAIN`, `SIGNUPS_ALLOWED`, `CLIENT_SUPPRESS_ONBOARDING`,
`EXPERIMENTAL_CLIENT_FEATURE_FLAGS`, `SERVER_VERSION` and `GIT_HASH`. No current
resolved setting disables admin authentication. `src/env.ts` separately declares
`ADMIN_SETUP_TOKEN` and `AUTH_KEK`; absence is not an authentication exemption.
There is no current SSO or Cloudflare Access provider/setting to exercise.

Fixtures use the real synthetic D1 config store and both load/validate entry
points, including a repeated cached load. Profiles cover defaults with absent
admin secrets, enabled Worker vars, enabled vars winning over disabled D1
values, and disabled vars winning over enabled D1 values. Enabled profiles include every current allowed
client flag and generated, format-valid synthetic admin secrets. The resolved
field-name assertion makes additions visible for a new coverage assessment.

Every current protected operation must return the explicit anonymous 401 JSON
response at root and under a single-segment `/vault` installation, both with and
without a trailing slash. Probes pass through the real Worker fetch edge
(`src/index.ts`); unprefixed operations on a prefixed installation must be 404.
Requests carry a valid same-origin header, so an unrelated Origin rejection is
not mistaken for session enforcement. Fallback counters are reset per probe;
a rate-limit response cannot make the invariant pass.

The edge and admin-site resolution currently read Worker `DOMAIN` directly.
The shared config resolver also prefers Worker `DOMAIN`, but can use a D1 override
when the Worker var is absent. Each prefix fixture supplies Worker `DOMAIN`;
these checks do not establish override-only prefix routing. General setting-writer/reset
alignment, deployment qualification and ingress provenance are not established by
this offline output.

## Negative controls and limits

The same denial assertion is applied to test-only Hono fixtures derived from the
current protected entries. Under every configuration profile, a sentinel handler
proves real registration refuses the request before handler-level session
rechecks can mask a missing or settings-dependent admission guard.
For each operation, removing that fixture's guard must make the assertion fail.
Another fixture deliberately skips admission when the existing `SIGNUPS_ALLOWED`
value is `true`: its default configuration passes and its enabled configuration
must fail the same assertion. No bypass is added to app code. Empty probe lists
and weakened inventory labels are also rejected explicitly.

This is a regression invariant over the current route/config surface, not proof
against arbitrary future code, every combination of future settings, or an
operational penetration test. Existing session, bootstrap, CSRF and login tests
remain responsible for their positive and malformed-credential cases. No live
oracle, external request, resource provisioning or production enforcement is
part of these tests. Broader admin features, SSO/Access decisions, admin step-up,
cache/rate-limit qualification and full milestone acceptance remain separate.
