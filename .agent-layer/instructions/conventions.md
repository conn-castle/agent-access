# Agent Access Conventions

Read `NORTH_STAR.md` before changing product behavior or wire contracts.

- **Public repository hygiene:** Never commit personal emails, hostnames,
  account IDs, secrets, or machine-specific paths.
- **Keep it minimal:** No speculative features, built-in per-provider CLI
  adapters, or legacy compatibility shims. Prefer clean breaking changes over
  parallel formats or workarounds.
- **Single source of truth:** Keep code, Protobuf schemas, CLI `--help`, and
  tests canonical. Do not commit speculative specs, roadmaps, or pre-build
  architecture docs that will drift from code; keep active build notes in
  `.agent-layer/working/`.
- **Single wire contract:** Define shared payloads and frames once in
  `protocol/` (Protobuf) and generate Go and Swift types; strictly validate
  required fields, enums, and `oneof`s at decode time, and discard unknown
  optional fields.
- **Confidentiality boundary:** Never log or store plaintext E2EE payloads,
  OAuth URLs, authorization codes, or tokens on the relay.
- **Zero-trust E2EE invariants:** Maintain per-host HKDF keys, random-salted
  standalone envelopes, per-direction counter-nonce live sessions, AAD binding,
  and MITM-resistant pairing; never regress to plaintext relay payloads.
- **Apple hardware invariants:**
  - iOS loopback forwarding requires `NSLocalNetworkUsageDescription` in
    `Info.plist` so `SFSafariViewController` can connect to the in-app
    `NWListener` on `127.0.0.1`.
  - macOS floating `NSPanel` must use explicit AppKit frame sizing rather
    than `NSHostingController.sizingOptions = [.preferredContentSize]` with
    dynamic SwiftUI state (avoids AppKit constraint-loop crashes).
- **Shared caches:** Keep Go, Node/CDK, and Swift caches in their default
  per-user locations, never inside the repository checkout.
- **Canonical checks:** Keep local and CI verification aligned through
  `Makefile` (`make check`).
- **Shared desktops:** Use `make check-apple-headless` locally. Run app tests,
  Simulator automation and native screenshots on an isolated Mac or hosted
  runner. They open windows and can interrupt a desktop session.
