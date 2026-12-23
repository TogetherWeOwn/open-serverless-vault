<!--
This repo is private. Do not put internal card IDs, threat-model detail, secrets,
.dev.vars values, or customer data in the title, the body, a commit message or the
branch name.

https://github.com/backnotprop/pstack/blob/main/skills/poteto-mode/playbooks/opening-a-pr.md
Title: `type(scope): subject`, naming a real symbol when one carries the change. Body: a one-minute briefing under 40 lines with these `##` headings in order, dropping empty ones: `## Why`, `## What changed`, `## Scope`, `## Tradeoffs` (only rejected alternatives a reviewer would otherwise ask about), `## Blast Radius`, `## Verification`.
-->

## Why

## What changed

## Scope

## Tradeoffs

## Blast Radius

## Verification

## Clean-room checklist (required)

- [ ] I did not copy from reference implementations (Vaultwarden, NodeWarden, Vaultur,
  Bitwarden server, or anything under `/bitwarden_license/`).
- [ ] Sources consulted (research docs, specs, standards):
- [ ] Every source file I added carries `SPDX-License-Identifier: AGPL-3.0-or-later`.
- [ ] No secret, `.dev.vars`, or `node_modules/` is in the diff.

## DCO

- [ ] Every commit is signed off (`git commit -s`).
