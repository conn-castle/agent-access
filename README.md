<p align="center">
  <img src="web/images/agent-access.svg" width="80" alt="">
</p>

<h1 align="center">Agent Access</h1>

<p align="center">Approve AI coding agent CLI logins from your Mac, iPhone, or iPad—without expired OAuth links or stolen window focus.</p>

<p align="center">
  <a href="https://apps.apple.com/us/app/agent-access-human-auth/id6846289072"><img src="web/images/app-store.svg" height="48" alt="Download on the App Store for Mac, iPhone, and iPad"></a>
</p>

<p align="center">
  <strong>Mac, iPhone &amp; iPad</strong> · 14-day free trial, then <strong>$12/year</strong> ($1/month) for all your devices &amp; hosts
</p>

<p align="center">
  <a href="https://agent-access.dev/">Website</a> ·
  <a href="https://agent-access.dev/docs/">CLI Docs</a> ·
  <a href="https://agent-access.dev/llms.txt">llms.txt</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="https://github.com/conn-castle/agent-access/releases">Releases</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/images/mac-request-dark.webp">
    <source media="(prefers-color-scheme: light)" srcset="web/images/mac-request.webp">
    <img src="web/images/mac-request.webp" width="294" alt="Mac panel showing why the agent needs GitHub access and the gh auth login --web command">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="web/images/iphone-request-dark.webp">
    <source media="(prefers-color-scheme: light)" srcset="web/images/iphone-request.webp">
    <img src="web/images/iphone-request.webp" width="155" alt="GitHub login request on iPhone with Start, Snooze, and Deny controls">
  </picture>
</p>

## How it works

Agent Access brings end-to-end encrypted, human-in-the-loop authentication to AI coding agents. When an agent hits an expired CLI session, it queues an encrypted request with the command and reason instead of starting a short-lived login link while you are away. A focus-safe corner panel appears on your Mac first (and escalates to iPhone and iPad if you are away). The command runs on the agent’s machine only after you tap **Start**, so every login works on the first try.

## Quickstart

### 1. Get the Apple app

[Download Agent Access on the App Store](https://apps.apple.com/us/app/agent-access-human-auth/id6846289072) for **Mac, iPhone, and iPad** (free to download; 14-day free trial, then $12/year — $1/month covering all Apple devices and paired CLI hosts). See [pricing and FAQ](https://agent-access.dev/#pricing).

### 2. Install the CLI and pair a host

On each Mac or Linux machine where your agents run, use Homebrew. If you previously installed the cask, [migrate it first](#installation-notes).

```bash
brew install conn-castle/tap/agent-access
agent-access init
```

In Agent Access, open **Devices → Add Host** and scan the QR code or paste the pairing code.

### 3. Request a login and wait for Start

For example, an agent that needs GitHub access can run the following with the GitHub CLI installed on the host.

```bash
REQ_ID=$(agent-access request \
  --reason "Open a pull request on GitHub." \
  --account "work-github" \
  --harness "claude" \
  --model "fable" \
  -- gh auth login --web)

agent-access wait --timeout 60s "$REQ_ID"
```

Tap **Start** in the app to run `gh auth login --web`, then complete the GitHub login. If `wait` times out, the request stays active. Run `wait` again with the same ID.

## CLI reference

### Installation notes

To move an existing Cask install, run `brew update`, then
`brew uninstall --cask agent-access`, then the [Homebrew install command](#2-install-the-cli-and-pair-a-host). Keep
your configuration and credentials by omitting `--zap`.

Prebuilt release tarballs (macOS `arm64`, Linux `amd64`/`arm64`) and `checksums.txt` are also published on [GitHub Releases](https://github.com/conn-castle/agent-access/releases). Install standalone binaries into a user-writable directory such as `~/.local/bin/agent-access` so automatic CLI updates work without `sudo`.

The CLI automatically checks the relay for newer releases on `init` and `request` and updates itself (set `AGENT_ACCESS_NO_AUTO_UPDATE=1` to disable).

### Wait for completion or check status

`agent-access request` immediately returns a request ID and launches a detached local helper. The helper waits for **Start** before running the command in a pseudoterminal (PTY).

```bash
# Check current state immediately
agent-access wait --timeout 0 "$REQ_ID"

# Machine-readable output
agent-access wait --timeout 60s --json "$REQ_ID"
```

With CLI and Apple app 0.2.0 or later, when you deny a request in the Apple app you can optionally type a short reason (for example, "wrong AWS account, retry with the prod profile"). The reason is end-to-end encrypted and returned to the agent: `wait` prints `denied (reason=<text>)`, or `"deny_reason": "<text>"` with `--json`. A denial without a reason prints plain `denied` and omits `deny_reason`.

### Cancel an active request

```bash
agent-access cancel "$REQ_ID"
```

Run `agent-access <command> --help` for full flag details.

### CLI Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success (including valid state returned by `wait`) |
| `1` | General or unexpected error |
| `2` | Host not paired or pairing revoked (`not-paired`) |
| `3` | Relay unreachable or transient network error (`service-unreachable`) |
| `4` | Subscription inactive (`subscription-inactive`) |
| `5` | Request not found (`not-found`) |
| `6` | Mandatory CLI upgrade failed (`upgrade-required`) |
| `7` | `wait`: the request is pending but no Agent Access app could be notified (`undeliverable`). Update or open the app, then `wait` again; do not resubmit. |
| `64` | Invalid CLI arguments (`invalid-arguments`) |

## Security & Zero-Trust Architecture

The hosted relay uses `https://api.agent-access.dev` for requests and `wss://ws.agent-access.dev` for live sessions. End-to-end encryption keeps commands, reasons, OAuth URLs, authorization codes, and provider credentials private from the relay.

- **End-to-End Encryption (E2EE):** A 32-byte Account Key is generated on your Apple device and synced only via iCloud Keychain. Each paired host receives a unique HKDF-derived host key sealed over MITM-resistant HPKE during pairing.
- **Authenticated Session Framing:** Live PTY output, stdin, captured URLs, and tunneled `127.0.0.1` OAuth loopback callbacks are encrypted end-to-end with per-request, per-direction counter nonces and associated data (AAD).
- **Screen-Sharing Safe macOS Panel:** The collapsed macOS floating panel displays only generic text—never host names, repositories, accounts, commands, or reasons—until you explicitly expand it.
- **No Credential Vaulting:** Agent Access relies on each CLI's native login command and never stores provider tokens or maintains custom per-provider adapters.

## Repository Layout

- `cli/` — Go CLI (`agent-access`) and detached PTY/loopback helper
- `relay/` — Go hosted relay server (HTTP/Protobuf, WebSocket broker, APNs, App Store Server API, DynamoDB)
- `protocol/` — Canonical Protobuf wire schema (`agentaccess.proto`) and generated Go/Swift types
- `internal/e2ee/` — Shared Go E2EE primitives (cross-verified with Swift interop tests)
- `apple/` — Native SwiftUI/AppKit macOS app, iOS/iPadOS app, and `AgentAccessCore` Swift package
- `infra/` — AWS CDK (TypeScript) for API Gateway, Lambda, Step Functions, S3, DynamoDB, and CloudWatch
- `web/` — Static site and Cloudflare Pages Function for `agent-access.dev`

## Development

All local and CI checks run through the canonical [Makefile](Makefile):

```bash
make check        # Go fmt, go vet, protobuf drift check, and race-enabled Go + Swift interop tests
make check-apple-headless  # Static checks, SwiftPM tests and compilation of apps and tests without launching them
make check-apple  # Apple static invariants, SwiftPM tests, macOS tests, and iOS Simulator tests
make check-infra  # AWS CDK TypeScript tests and synth verification
make check-web    # Static website and Cloudflare Pages Function tests
```

On a shared desktop, use `make check-apple-headless`. The full `make check-apple` suite opens Mac windows and runs iOS app tests, including Safari presentation. Pull request CI runs those tests on hosted Macs.

### Native Apple screenshots

Use a dedicated Mac or macOS VM with Xcode, XcodeGen and an unlocked desktop. Captures present real windows and can take focus. Run the following from the repository root. Choose iOS runtimes with both iPhone and iPad support.

```bash
xcodegen generate --spec apple/project.yml --project apple
make screenshots
make screenshots PLATFORM=mac SCENE=devices APPEARANCE=dark
make screenshots PLATFORM=iphone SCENE=history.detail
make screenshots PLATFORM=ipad BASELINE=".agent-layer/cache/screenshots/<previous-run>"
```

The runner builds unsigned Debug apps with a separate bundle ID and synthetic data. Mac captures use ScreenCaptureKit for the fixture’s own windows. Leave menu bar space for the shield. Simulator runs create or reuse dedicated devices named `Agent Access Capture iPhone` and `Agent Access Capture iPad`. They install and remove the test app and temporarily change appearance, text size and status bar. When the capture harness changes, pull request CI checks light and dark captures on hosted Macs without uploading the images. Keep these devices free of personal data. Use `IPHONE_UDID` or `IPAD_UDID` to select among matching devices.

Open `index.html` under the printed run directory to compare PNGs. Check `manifest.json` for failures and unchecked interactions. Run `python3 -B apple/scripts/screenshots.py --help` for scene names. The optional `AgentAccessCaptureUITests` scheme exercises the History and live session controls on Simulator with `AGENT_ACCESS_BUNDLE_ID=com.conncastle.agentaccess.capture` and signing and entitlements disabled.

For delivery, migration and rollback, see [Releases](RELEASE.md).

See [NORTH_STAR.md](NORTH_STAR.md) for product invariants and scope principles.

## License

Source-available under the [PolyForm Perimeter License 1.0.1](LICENSE).
External pull requests are not accepted.

Vendored third-party components and imported agent instructions/skills remain under their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
