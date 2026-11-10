// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { checkInstallPolicy } from "../check-install-policy.mjs";

const good =
  "ignoreScripts: true\nminimumReleaseAge: 4320\nonlyBuiltDependencies: []\nstrictDepBuilds: true\n";
describe("pre-acquisition override guard", () => {
  it("accepts canonical settings and registry-only config", () => {
    assert.deepEqual(
      checkInstallPolicy(good, {}, [[".npmrc", "registry=https://registry.npmjs.org/\n"]]),
      [],
    );
  });
  it("refuses missing, duplicate or weakened native controls", () => {
    for (const text of [
      good.replace("4320", "1440"),
      good.replace("true", "false"),
      `${good}ignoreScripts: false\n`,
      good.replace("ignoreScripts: true\n", ""),
    ])
      assert.ok(checkInstallPolicy(text, {}, []).length);
  });
  it("refuses extra workspace exemptions and alternate YAML policy forms before acquisition", () => {
    for (const extra of [
      'minimumReleaseAgeExclude: ["*"]',
      "dangerouslyAllowAllBuilds: true",
      '"minimumReleaseAge": 0',
      "<<: {minimumReleaseAge: 0}",
      "futurePolicy: true",
    ])
      assert.ok(checkInstallPolicy(`${good}${extra}\n`, {}, []).length);
    assert.deepEqual(
      checkInstallPolicy(`packages:\n  - "apps/*"\n  - "tools/*"\n${good}`, {}, []),
      [],
    );
  });
  it("refuses environment, manifest, npmrc and executable hook overrides", () => {
    for (const key of [
      "npm_config_ignore_scripts",
      "NPM_CONFIG_MINIMUM_RELEASE_AGE",
      "PNPM_CONFIG_PNPMFILE",
      "NPM_CONFIG_USERCONFIG",
    ])
      assert.ok(checkInstallPolicy(good, { [key]: "false" }, []).length);
    for (const file of [
      ["tools/contract/.npmrc", "ignore-scripts=false"],
      [".pnpmfile.cjs", "export default {}"],
      ["tools/contract/package.json", '{"pnpm":{"ignoreScripts":false}}'],
      ["package.json", '{"scripts":{"prepare":"marker"}}'],
    ])
      assert.ok(checkInstallPolicy(good, {}, [file]).length);
  });
});
