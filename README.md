# Agent Access

Hosted cross-device authentication relay for AI agents ([agent-access.dev](https://agent-access.dev)).

Agent Access solves a recurring problem when running coding agents: short-lived CLI logins (`gh auth login`, `aws sso login`, `gcloud auth login`, OAuth browser flows, device-code flows) expire before a human sees them.

- **For agents (`agent-access` CLI):** submit a durable auth request with clear context, wait safely without losing progress on timeouts, and receive an unambiguous terminal state.
- **For humans (native macOS, iPhone, and iPad app):** get calm, non-disruptive notifications when an agent needs authentication, review the exact command and reason, and finish the login in seconds—even away from your desk.

## Install

### CLI (macOS & Linux)

Install via Homebrew:

```bash
brew install conn-castle/tap/agent-access
```

To move an existing Cask install, run `brew update`, then
`brew uninstall --cask agent-access`, then the install command above. Keep
your configuration and credentials by omitting `--zap`.

Prebuilt release tarballs (macOS `arm64`, Linux `amd64`/`arm64`) and `checksums.txt` are also published on [GitHub Releases](https://github.com/conn-castle/agent-access/releases). Install standalone binaries into a user-writable directory such as `~/.local/bin/agent-access` so automatic CLI updates work without `sudo`.

The CLI automatically checks the relay for newer releases on `init` and `request` and updates itself seamlessly (set `AGENT_ACCESS_NO_AUTO_UPDATE=1` to disable).

### Apple App (macOS, iPhone & iPad)

Pairing a host requires the Agent Access app. See [pricing and app availability](https://agent-access.dev/#pricing).

## Quickstart

### 1. Pair a host

On each machine where your AI agents run:

```bash
agent-access init
```

Open **Agent Access** on your Mac, iPhone, or iPad → **Devices → Add Host**, and scan the QR code (or paste the pairing code).

### 2. Request authentication (called by an agent)

```bash
REQ_ID=$(agent-access request \
  --reason "Create a pull request and inspect CI status" \
  --account "work-github" \
  --harness "claude" \
  --model "fable" \
  -- gh auth login --web)
```

`agent-access request` immediately returns the request ID and spawns a detached local helper that stays ready to run the command inside a PTY once you tap **Start** in the Apple app.

### 3. Wait for completion or check status

```bash
# Wait up to 60s (timeouts do NOT cancel the request)
agent-access wait --timeout 60s "$REQ_ID"

# Check current state immediately
agent-access wait --timeout 0 "$REQ_ID"

# Machine-readable output
agent-access wait --timeout 60s --json "$REQ_ID"
```

With CLI and Apple app 0.2.0 or later, when you deny a request in the Apple app you can optionally type a short reason (for example, "wrong AWS account, retry with the prod profile"). The reason is end-to-end encrypted and returned to the agent: `wait` prints `denied (reason=<text>)`, or `"deny_reason": "<text>"` with `--json`. A denial without a reason prints plain `denied` and omits `deny_reason`.

### 4. Cancel an active request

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

Agent Access is designed so the hosted relay (`https://relay.agent-access.dev`) never sees plaintext commands, reasons, OAuth URLs, authorization codes, or credentials:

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
- `infra/` — AWS CDK (TypeScript) infrastructure stack (Fargate, ALB, DynamoDB, CloudWatch)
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
