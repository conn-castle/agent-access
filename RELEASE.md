# Delivering Agent Access

**Delivery** runs on current main after both Linux and macOS push CI jobs
succeed. It also reconciles daily at 09:17 America/New_York. Monday submits
changed Apple builds for review and release on approval. Dispatch **Delivery**
on main with **promote** for an urgent submission and request expedited review
from Apple separately. Dispatch without **promote** to retry on fresh state.

## Enable once

Before merging, require both CI jobs and review on main, including workflows
and public copy. Restrict each environment below to the main branch only.
Reserve creation of immutable `v*` and `delivery/**` tags to Delivery. Allow
Actions release, tag and provenance writes. Keep credentials in their respective
environments. Set repository variable `DELIVERY_ENABLED=true` only after
authorization and the Pages cutover.

| Environment | Prerequisites |
| --- | --- |
| `pages` | Keep the existing Pages Git connection. Reserve the `pages` branch for Delivery. The web job uses its own GitHub checkout credentials with `contents: write`. No Cloudflare token or new secret is needed. |
| `apple` | Secrets `APPLE_TEAM_ID`, `ASC_ISSUER_ID`, `ASC_KEY_ID`, `ASC_PRIVATE_KEY` (raw team p8). Allow App Manager review and upload operations, automatic provisioning and cloud signing. Verify the team ID matches the existing Keychain prefix. Confirm bundle, entitlements, contracts, subscription, compliance, listing, screenshots and review access on both platforms. Set `BETA_GROUP` to the internal group name with testers. |
| `relay` | Secret `DEPLOY_ROLE` (role ARN). Require [immutable GitHub OIDC](https://docs.github.com/en/actions/reference/security/oidc) with exact StringEquals audience `sts.amazonaws.com` and subject `repo:conn-castle@<owner-id>/agent-access@<repo-id>:environment:relay`. Allow role inspection, existing AgentAccessStack CDK change sets in us-east-1, ECS inspection and consistent DynamoDB scans. Grant `cloudformation:ListStackResources`, `elasticloadbalancing:DescribeListeners` and `elasticloadbalancing:DescribeListenerCertificates` to preserve the stack's single HTTPS certificate at synth. Verify bootstrap, ACM, runtime SSM values and table recovery. |
| `cli` | Same `APPLE_TEAM_ID`, [GoReleaser signing](https://goreleaser.com/customization/sign/notarize/) secrets `APPLE_DEVELOPER_ID_CERT` (base64 p12), `APPLE_DEVELOPER_ID_PASSWORD`, `APPLE_NOTARY_ISSUER_ID`, `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_KEY` (base64 p8). Install the bot App identified by `HOMEBREW_TAP_APP_ID` and `HOMEBREW_TAP_PRIVATE_KEY` on homebrew-tap only with contents and PR write. Confirm the tap recognizes the bot and owns test-bot and merge. |

### Pages cutover

1. Keep automatic production builds on `main` paused. Keep the root at `web/`,
   [watch paths](https://developers.cloudflare.com/pages/configuration/build-watch-paths/)
   at `web/*` and previews on for all non-production branches.
2. Once approved, push a normal same-repository PR with a change under `web/`.
   Confirm Pages **automatically** built the exact pushed commit and compare
   the preview home and docs byte for byte with that source. A manual build
   cannot prove the trigger works. If the automatic build is missing or fails,
   stop and inspect the [Git integration](https://developers.cloudflare.com/pages/configuration/git-integration/github-integration/).
3. Only after that check and rollout approval, select `pages` as production in
   [Settings → Build → Branch control](https://developers.cloudflare.com/pages/configuration/branch-build-controls/)
   and enable automatic production deployments. If the branch is unavailable,
   hold the cutover for an approved site-only bootstrap. Never seed it from
   `main` history.

Delivery creates a site-only root commit and then fast-forwards `pages`.
It publishes static files, Functions and the green main SHA in
`web/revision.txt`. On the first push confirm an automatic production build
for the **pages commit**. Delivery records `web` or `web-store` on the **main
commit** only after the revision, home and docs match on `agent-access.dev`.
A missing build or persistent mismatch fails the job. Inspect the build and
branch settings before retrying. Identical content only repeats verification,
so a retry cannot trigger a missing build. There is no direct upload fallback.

## First activation

Fresh runners archive without a development certificate and attach the app's
entitlements with an ad hoc signature. Xcode requests automatic signing at
export. Verify distribution signing, provisioning and the installed entitlements
on both platforms before promotion. A local archive cannot prove cloud signing.

1. Leave native Mac 0.1.0 review untouched. Ship the new readers to internal
   TestFlight when each platform is clear. Test both against production with
   0.1.4, including pairing continuity, retained and pending requests, a live
   session and bare denial. Upgrade native Mac over TestFlight 0.1.0 (7).
   Preserve path, team, bundle, Keychain, privacy and launch approvals.
2. Review the corrected store draft and approved copy. Submit both readers.
   Verify real public downloads on iPhone/iPad and native Mac, then update
   registered devices. TestFlight and iPad compatibility on Mac do not
   qualify. Check account continuity, paired hosts and stable Homebrew
   links or standalone locations. Record exact builds and results privately.
3. Only after verification and clearance, set **apple** variable
   `FIRST_READERS` to the two printed candidate names separated by a comma,
   iOS first, no spaces. Dispatch on green main. Both downloadable versions,
   builds and GitHub source receipts must match. Until then the relay and
   CLI stay held and the website advertises only the verified iOS listing.
4. Keep hosts quiet for the single-task restarts. Delivery requires two
   consistent zero-active counts before executing each change set. It verifies
   table identity, ECS and HTTPS revision. The bridge accepts supported 0.1.x
   requests through 0.1.4. Before signing, CI exercises the public readers
   against the effective relay source. Delivery checks prior and new Mac
   signatures and notarization, verifies archive provenance, waits for the
   tap PR merge and tests the installed Formula before setting Latest.
   Activation raises the minimum to 0.2.0 and checks HTTP 426. The next
   reconciliation enables native Mac availability on Pages.
5. With authorization, run `make verify-release` on the upgraded Mac with
   `MAC_APP` and `APPLE_TEAM_ID` set. Test each host, denial with and without
   a reason, signed version switches via the same link, notifications and
   loopback. Never reset approvals, erase records or re-pair to mask failures.

## Routine delivery and recovery

Compare each component to its last verified source. CLI starts at 0.2.0,
then advances minor for protocol schema changes and patch otherwise. Apple
increments builds per platform, starting a new patch after publication.
Review user-facing changes in `delivery/apple-notes.json` with the code.
The reviewed maintenance text covers routine fixes. Conflicting draft copy
blocks submission. Existing reviews stay untouched. At 15 days remaining,
an unchanged public build gets a TestFlight-only refresh.

Wait for group membership and internal testing even for automatic groups.
An active review holds only its own platform. Check promotion warnings and
dispatch again when clear. Delivery prepares every eligible draft before
submitting any. Check both platforms if submission stops partway through.
The relay and CLI still require both verified downloadable readers.

For a failed export, check the upload reservation and ASC. If ASC has no
matching build, dispatch once to record the first absence under
`delivery/missing/`. Wait at least one hour before checking again. A build
still processing or an ambiguous number cannot be superseded. For a confirmed
absence or a failed, invalid or expired upload, merge a platform or signing
pipeline fix. If only credentials changed, confirm the failure in ASC and
dispatch with **retry_upload** set to the exact reservation suffix, for example
`IOS/10-0.2.0-candidate`. Delivery reserves a higher number and keeps the old
receipts. A recovered valid upload needs a fresh run for promotion.

Run `make check check-release check-compatibility check-e2e check-apple check-infra check-web`
after `npm ci` in infra with Python 3.12, actionlint and ShellCheck installed.
CI sets `RELEASED_TAG` from Latest alongside the pinned 0.1.4 checks.

On failure disable delivery. Inspect provider state and `delivery/` tags for
upload reservations, IOS and MAC_OS qualification, public readers, relay,
formula, activated and web or web-store. Reconcile ambiguous uploads, drafts
or pending PRs before retrying. Never move tags or replace published assets.
Restore the last verified Pages deployment or the immediately preceding
verified ECS revision, preserving the CLI minimum and sealed request support.
Keep both readers. Leave relay receipts intact and merge a relay fix on main.
Only a new relay deployment can roll forward from the previous verified
revision. Unknown live revisions block deployment. The CLI stays held until
the fixed relay is verified. Check recovery before resuming routine delivery.
