# Delivering Agent Access

**Delivery** runs on current main after both Linux and macOS push CI jobs
succeed. It also reconciles daily at 09:17 America/New_York. After first
activation, Monday runs submit changed Apple builds for review and release
on approval. For an urgent submission, dispatch **Delivery** on main with
**promote** and request expedited review from Apple separately. Dispatch
without **promote** to retry on fresh state.

## Enable once

Before merging, require both CI jobs and review on main, including workflows
and public copy. Restrict each environment below to the main branch only.
Reserve creation of immutable `v*` and `delivery/**` tags to Delivery. Allow
Actions release, tag and provenance writes. Keep credentials in their respective
environments. Set repository variable `DELIVERY_ENABLED=true` only after
authorization and the Pages cutover.

| Environment | Prerequisites |
| --- | --- |
| `pages` | Reserve the `pages` branch for Delivery. Store only the Agent Access hook URL as `PAGES_DEPLOY_HOOK` in this main-only environment. The web job pushes with its own checkout credentials. No Cloudflare API token or additional GitHub App access is needed. |
| `apple` | Secrets `APPLE_TEAM_ID`, `ASC_ISSUER_ID`, `ASC_KEY_ID`, `ASC_PRIVATE_KEY` (raw team p8). Keep the approved App Manager key for App Store Connect API operations and upload only. Configure [manual signing](#apple-signing-and-renewal). Confirm bundle, entitlements, contracts, subscription, compliance, listing, screenshots and review access on both platforms. Set `BETA_GROUP` to the internal group name with testers. |
| `relay` | Secret `DEPLOY_ROLE` (role ARN). Require [immutable GitHub OIDC](https://docs.github.com/en/actions/reference/security/oidc) with one web identity Allow and exact [AWS StringEquals conditions](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) for audience `sts.amazonaws.com`, subject `repo:conn-castle@<owner-id>/agent-access@<repo-id>:environment:relay`, ref `refs/heads/main` and workflow `Delivery`. See relay setup below. |
| `cli` | Same `APPLE_TEAM_ID`, [GoReleaser signing](https://goreleaser.com/customization/sign/notarize/) secrets `APPLE_DEVELOPER_ID_CERT` (base64 p12), `APPLE_DEVELOPER_ID_PASSWORD`, `APPLE_NOTARY_ISSUER_ID`, `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_KEY` (base64 p8). Install the bot App identified by `HOMEBREW_TAP_APP_ID` and `HOMEBREW_TAP_PRIVATE_KEY` on homebrew-tap only with contents and PR write. Confirm the tap recognizes the bot and owns test-bot and merge. |

### Pages cutover

1. Keep production on `main` with automatic production deployments paused.
   Keep the existing Git connection and `web/` root. Use the **Agent Access
   Delivery** [deploy hook](https://developers.cloudflare.com/pages/configuration/deploy-hooks/)
   on the `agent-access` project, targeting only `pages`. Treat its URL as a
   secret. Never put it in command arguments, logs or the repository.
2. Before cutover, verify a hook-triggered **preview** for the exact site
   commit on `pages`. Compare home, docs and `revision.txt` byte for byte with
   that tree. The revision must identify the green `main` source. Confirm the
   production deployment and site are unchanged.
3. Only with separate rollout approval, select `pages` as the production
   branch. Keep automatic Git production builds off. On first delivery,
   confirm the hook built the expected commit in production. If it fails
   or still builds a preview, stop and inspect the branch and hook settings.

Delivery fast-forwards the site-only branch with static files, Functions and
the source SHA. It checks the remote tip and calls the hook even on retries
where the tree is identical and no push occurs. Hook failure or a persistent
content mismatch fails the job without a fallback upload. Delivery records
`web` or `web-store` on the source commit only after the revision, home and
docs match on `agent-access.dev` and the branch still points to that build.

## Apple signing and renewal

Keep `DELIVERY_ENABLED=false` during setup. Leave `FIRST_READERS` unset until the
first activation checks below pass. The signing operator uses the existing
team and explicit App ID `com.conncastle.agentaccess` for both apps. Confirm
the App ID prefix and existing Keychain group still match
`APPLE_TEAM_ID.com.conncastle.agentaccess`. Stop on a mismatch.

Store these five secrets only in the protected, main-only **apple** environment.
Use single-line base64 for each binary and a shared strong, single-line password
for both PKCS#12 exports. Never pass secrets as command arguments or include
them in logs, Git, chat or workflow artifacts.

| Secret | Value |
| --- | --- |
| `APPLE_DISTRIBUTION_P12` | Apple Distribution certificate and private key for both apps |
| `MAC_INSTALLER_DISTRIBUTION_P12` | Mac Installer Distribution certificate and private key for the native Mac package |
| `APPLE_SIGNING_PASSWORD` | Password for both encrypted PKCS#12 files |
| `IOS_APP_STORE_PROFILE` | iOS App Store Connect profile (.mobileprovision) |
| `MAC_APP_STORE_PROFILE` | Mac App Store Connect profile for native macOS (.provisionprofile) |

Select the same Apple Distribution certificate in both [App Store profiles](https://developer.apple.com/help/account/provisioning-profiles/create-an-app-store-provisioning-profile/).
Preserve Sign in with Apple, Keychain access, production iOS push and time-sensitive
notifications, and the Mac sandbox with client and server networking.
Keep CLI Developer ID and notarization credentials separate.

On the [hosted runner](https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications),
XcodeGen applies a temporary signing configuration only to the selected app’s
Release target. Xcode signs the archive and export with the exact profile UUID
and expands the app entitlements, including [production push on iOS](https://developer.apple.com/documentation/bundleresources/entitlements/aps-environment).
Delivery checks the profile against the installed signing identity before
archive. It removes the temporary keychain, profile and configuration after
export and restores the runner’s keychain search list.

Before reserving an upload, Delivery checks the exported signature against
Apple’s trust anchor, team and bundle ID. It requires an embedded profile,
the expected version, build, Keychain group and production capabilities.
It uploads the IPA or PKG through the existing
[App Store Connect API](https://developer.apple.com/documentation/appstoreconnectapi/build-uploads).
A local failure creates no new reservation. Check the reported scheme,
stage, exit status and signing hint. Verify the matching certificate, profile
and capabilities privately. Keep raw Xcode logs off Actions output and
artifacts because they can include identity details.

Track both certificate and profile expiration dates privately. Before expiry,
pause Delivery and wait for active runs to finish. With separate authorization,
renew affected material and update the corresponding environment secrets
together. A new Apple Distribution certificate requires both matching profiles.
A password change requires both encrypted exports. Keep the App Manager key
unchanged. Do not revoke existing identities. Resume only with rollout approval.

## First activation

Verify distribution signing, provisioning and the installed entitlements
on both platforms before promotion. Offline tests cannot prove store acceptance.

1. Leave native Mac 0.1.0 review untouched. Delivery ships newer builds to
   internal TestFlight even while an active public App Review is underway,
   without modifying that review. Test both against production with
   0.1.4, including pairing continuity, retained and pending requests, a live
   session and bare denial. Upgrade native Mac over TestFlight 0.1.0 (7).
   Preserve path, team, bundle, Keychain, privacy and launch approvals.
   Use the authenticated App Store Connect (ASC) API to look up each tested
   build by platform, app version and build number. Record the build resource’s
   `id` privately alongside the test results.
2. Once both platforms are clear of earlier reviews and both signed upgrades
   pass live tests, review the corrected store draft and approved copy. The
   steward dispatches **Delivery** on green main with `promote=true`,
   `tested_ios_build_id` and `tested_mac_os_build_id` using the recorded iOS
   and native macOS IDs. Do not enter build numbers, receipt names or commit
   SHAs.

   Before activation, missing, mismatched or held IDs block both drafts and
   submissions. Repeat live tests on any replacement, even from the same
   commit, before using its ID. For a partial retry, supply both IDs again.
   Delivery skips a build only if it is waiting for review, in review or
   publicly downloadable and its exact ID matches. It also verifies the
   `delivery/<platform>/<build>-<version>-candidate` tag against GitHub.
   The original 0.1.0 (7) cannot qualify on either platform.
   Scheduled runs cannot submit before activation. Automatic TestFlight and
   promotions after activation need no IDs.

   Verify real public downloads on iPhone/iPad and native Mac, then update
   registered devices. TestFlight and iPad compatibility on Mac do not
   qualify. Check account continuity, paired hosts and stable Homebrew
   links or standalone locations. Record exact builds and results privately.
3. Complete [relay setup](#relay-setup-and-infrastructure-changes) and CLI
   signing and tap setup. After verification and clearance, set the **apple**
   variable `FIRST_READERS` to the two printed candidate names separated by a comma,
   iOS first, no spaces. Dispatch on green main. Both downloadable versions,
   builds and GitHub source receipts must match. Until then the relay and
   CLI stay held and the website advertises only the verified iOS listing.
4. Serverless relay deployments are stateless and atomic: `delivery/relay.sh`
   builds a deterministic ARM64 Linux `bootstrap` zip, uploads it to
   `RelayArtifactBucket`, updates `RelayFunction`, publishes an immutable Lambda
   version, and atomically flips the `live` alias. It verifies `RelayTable`,
   `RelayBlobBucket`, Lambda configuration, and `https://api.agent-access.dev`
   revision and CLI minimum. Before signing, CI exercises the serverless wire
   contract and published serverless readers against the relay. Delivery checks
   prior and new Mac signatures and notarization, verifies archive provenance,
   waits for the tap PR merge and tests the installed Formula before setting
   Latest. Activation raises the minimum to 0.2.0 and checks HTTP 426. The next
   reconciliation enables native Mac availability on Pages.
5. With authorization, run `make verify-release` on the upgraded Mac with
   `MAC_APP` and `APPLE_TEAM_ID` set. Test each host, denial with and without
   a reason, signed version switches via the same link, notifications and
   loopback. Never reset approvals, erase records or re-pair to mask failures.

## Relay setup and infrastructure changes

Phase 1 deploys the serverless Go Lambda relay additively alongside the existing
ECS service in `AgentAccessStack`:
- Serverless endpoints: `https://api.agent-access.dev` (API Gateway HTTP API)
  and `wss://ws.agent-access.dev` (API Gateway WebSocket API), sharing a single
  ACM certificate (`ServerlessAcmCertificateArn`).
- Existing `RelayTable` keeps its original logical ID (zero table replacement);
  the serverless relay stamps `relay_mode="serverless"` on its `REQ#<id>/META`
  rows and isolates its active-request pointers under `SACTREQ#` so existing
  ECS (`relay.agent-access.dev`) stays undisturbed during Apple App Review
  overlap.
- Legacy ECS and serverless Lambda have separate CDK pins so updating Lambda
  revisions or raising the serverless `MIN_CLI_VERSION` floor never restarts or
  alters the legacy ECS task:
  - Legacy ECS pins: `RELAY_IMAGE_DIGEST`, `ECS_RELEASE_REVISION`,
    `ECS_MIN_CLI_VERSION`, `ACM_CERTIFICATE_ARN`.
  - Serverless Lambda pins: `RELAY_ARTIFACT_KEY`, `RELAY_ARTIFACT_SHA256`,
    `RELEASE_REVISION`, `MIN_CLI_VERSION`, `SERVERLESS_ACM_CERTIFICATE_ARN`.
- Scope the delivery OIDC role to its own `iam:GetRole`,
  `cloudformation:DescribeStacks` on `AgentAccessStack`, `s3:PutObject` on
  `RelayArtifactBucket` (`releases/*`), and `lambda:GetAlias`,
  `lambda:GetFunctionConfiguration`, `lambda:UpdateFunctionCode`,
  `lambda:UpdateFunctionConfiguration`, `lambda:PublishVersion`, and
  `lambda:UpdateAlias` on `RelayFunction` in `us-east-1`. No bootstrap roles,
  shared asset writes or CloudFormation writes. Review all workflow and Lambda
  artifact inputs as production code with access to relay data and SSM secrets.

### First serverless deployment (bootstrap sequence)

Because `RelayArtifactBucket` and `RelayFunction` live in the same stack and
`RelayFunction` validates `CodeSha256` against the pinned S3 object at creation,
perform the initial Phase 1 deployment in three operator steps while Delivery is
paused:

1. **Stage S3 buckets (no ECS or `RelayTable` changes):** Synthesize and deploy
   with `RELAY_BOOTSTRAP_BUCKETS_ONLY=1` alongside the live legacy ECS pins
   (`RELAY_IMAGE_DIGEST`, `ECS_RELEASE_REVISION`, `ECS_MIN_CLI_VERSION`,
   `ACM_CERTIFICATE_ARN`). Confirm the change set only adds `RelayArtifactBucket`
   and `RelayBlobBucket`, then record the `RelayArtifactBucketName` stack output.
2. **Build and upload the initial pinned Lambda zip:** From the reviewed `main`
   commit, run `./delivery/package-lambda.sh HEAD bin/relay-lambda.zip`. Note
   the printed `RELEASE_REVISION`, `RELAY_ARTIFACT_KEY`, and
   `RELAY_ARTIFACT_SHA256`, then upload the zip:
   `aws s3 cp bin/relay-lambda.zip "s3://<RelayArtifactBucketName>/<RELAY_ARTIFACT_KEY>"`.
3. **Create the serverless relay stack and DNS records:** Deploy `AgentAccessStack`
   without `RELAY_BOOTSTRAP_BUCKETS_ONLY`, pinning both the legacy ECS vars
   (unchanged) and the serverless vars from step 2 (`RELAY_ARTIFACT_KEY`,
   `RELAY_ARTIFACT_SHA256`, `RELEASE_REVISION`, `MIN_CLI_VERSION`,
   `SERVERLESS_ACM_CERTIFICATE_ARN`). Point Cloudflare CNAME records for
   `api.agent-access.dev` and `ws.agent-access.dev` to
   `ServerlessHttpApiCustomDomainTarget` and
   `ServerlessWebSocketApiCustomDomainTarget`, then verify
   `https://api.agent-access.dev/healthz` and `/v1/cli/version`.

Web and TestFlight can run with `DELIVERY_ENABLED=true` while relay setup
is pending. Keep `FIRST_READERS` unset until the first activation prerequisites
are met. Verify `RelayFunction`, `RelayLiveAlias`, `RelayArtifactBucket`,
`RelayBlobBucket`, `ServerlessHttpApi`, `ServerlessWebSocketApi`, `TimerMachine`,
SSM references, and `RelayTable` PITR recovery. Only after verification set
repository variables `VERIFIED_INFRA_TREE` to `git rev-parse HEAD:infra` and
`BOOTSTRAP_RELAY_REVISION` to `git rev-parse HEAD` (the exact reviewed `main`
commit deployed in step 3) on the reviewed main checkout. Delivery validates
`BOOTSTRAP_RELAY_REVISION` as an ancestor of `main` and accepts it only before
the first `delivery/relay/*` receipt exists, so `main` can advance during App
Review without blocking the first automated serverless deployment or weakening
unknown-revision rejection afterwards (unset `BOOTSTRAP_RELAY_REVISION` after
first activation).

Relay, CLI publication and activation each require that baseline, even if a
prior job was skipped. Only `infra/test/` is excluded from comparison. Mixed
code and infrastructure changes stay held until the infrastructure is verified.

For later infrastructure changes pause Delivery and wait for runs to finish.
Apply changes separately as an operator. Pin the live Lambda artifact's
`RELAY_ARTIFACT_KEY`, `RELAY_ARTIFACT_SHA256`, `RELEASE_REVISION`,
`MIN_CLI_VERSION`, and `SERVERLESS_ACM_CERTIFICATE_ARN` alongside the separate
legacy ECS pins (`RELAY_IMAGE_DIGEST`, `ECS_RELEASE_REVISION`,
`ECS_MIN_CLI_VERSION`, `ACM_CERTIFICATE_ARN`) at CDK synth. Review the change
set to confirm `RelayTable` and legacy ECS are untouched. Both CDK and
`delivery/relay.sh` enforce the pinned zip SHA-256 via `CodeSha256` on
`PublishVersion` and retain published Lambda versions for instant rollback.
Verify actual roles, `live` alias version, table, `https://api.agent-access.dev`
revision, and CLI floor after applying. Only then update `VERIFIED_INFRA_TREE`
and resume. Infrastructure alone needs no relay code receipt.

## Routine delivery and recovery

Compare each component to its last verified source. CLI starts at 0.2.0,
then advances minor for protocol schema changes and patch otherwise. Apple
increments builds per platform, starting a new patch after submission or
publication. Review user-facing changes in `delivery/apple-notes.json` with
the code. The reviewed maintenance text covers routine fixes. Conflicting
draft copy blocks submission. Existing reviews stay untouched. At 15 days
remaining, an unchanged public build gets a TestFlight-only refresh.

Wait for group membership and internal testing even for automatic groups.
An active review holds only public promotion on its own platform; internal
TestFlight delivery, upload recovery and refreshes for the next version
continue without touching the active review, and the tested candidate
remains eligible once clear. Check promotion warnings and dispatch again
when clear. Delivery prepares every eligible draft before submitting any.
Check both platforms if submission stops partway through. The relay and
CLI still require both verified downloadable readers.

After an interrupted upload, check the reservation and ASC. If ASC has no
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
Restore the last verified Pages deployment or roll back the Lambda `live` alias
to the immediately preceding verified version
(`aws lambda update-alias --function-name <RelayFunctionName> --name live --function-version <prev>`),
preserving the CLI minimum and sealed request support.
Keep both readers. Leave relay receipts intact and merge a relay fix on main.
Only a new relay deployment can roll forward from the previous verified
revision. Unknown live revisions block deployment. The CLI stays held until
the fixed relay is verified. Check recovery before resuming routine delivery.
