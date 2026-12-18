<p align="center">
  <img src="web/images/agent-access.svg" width="80" alt="">
</p>

<h1 align="center">Agent Access</h1>

<p align="center">Start your AI agent’s CLI login from your Mac, iPhone, or iPad when you’re ready.</p>

<p align="center">
  <a href="https://apps.apple.com/us/app/agent-access-human-auth/id6846289072"><img src="web/images/app-store.svg" height="48" alt="Download on the App Store for iPhone and iPad"></a>
</p>

<p align="center">
  <a href="https://agent-access.dev">Website</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#2-install-the-cli-and-pair-a-host">Install the CLI</a> ·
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

When your agent needs to sign in, it sends you the command and the reason. Review both, tap **Start**, and finish signing in. The command runs on the agent’s machine only after you tap **Start**, so a short-lived login link won’t expire while you’re away.

## Quickstart

### 1. Get the Apple app

[Download Agent Access on the App Store](https://apps.apple.com/us/app/agent-access-human-auth/id6846289072) for iPhone and iPad. Mac testers can update through TestFlight. See [pricing and availability](https://agent-access.dev/#pricing).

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
- `infra/` — AWS CDK (TypeScript) for API Gateway, Lambda, DynamoDB, CloudWatch, and the legacy Fargate relay
- `web/` — Static site and Cloudflare Pages Function for `agent-access.dev`

## Development

All local and CI checks run through the canonical [Makefile](Makefile):

```bash
make check        # Go fmt, go vet, protobuf drift check, and race-enabled Go + Swift interop tests
make check-apple  # Apple static invariants, SwiftPM tests, macOS tests, and iOS Simulator tests
make check-infra  # AWS CDK TypeScript tests and synth verification
make check-web    # Static website and Cloudflare Pages Function tests
```

For delivery, migration and rollback, see [Releases](RELEASE.md).

See [NORTH_STAR.md](NORTH_STAR.md) for product invariants and scope principles.

## License

Source-available under the [PolyForm Perimeter License 1.0.1](LICENSE).
External pull requests are not accepted.

Vendored third-party components and imported agent instructions/skills remain under their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
