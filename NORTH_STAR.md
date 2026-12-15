# North Star

Agent Access simplifies how AI agents get their human operators to complete
authentications they need—solving the recurring problem of short-lived logins
expiring before a human gets to them. The agent is the primary user of the CLI
(ask clearly, wait safely, receive an unambiguous result); the human is the
sole user of the Apple app (difficult to miss, non-disruptive notifications
across Mac, iPhone, and iPad).

Rely on each CLI's native login command rather than maintaining custom
per-provider adapters. Agent Access must stay a small set of general auth
mechanics, never a growing collection of provider-specific special cases. As
upstream tools change or new CLIs appear, they should work immediately without
code changes in Agent Access.

Simplicity is the hard constraint. Use the minimum code, tools, and moving
parts required. Prefer clean breaking changes over legacy compatibility shims
or parallel formats—evolve the protocol and design cleanly rather than working
around existing code. Agent Access is not a credential vault, a cross-machine
token syncer, a password manager, or a general notification hub. When there is
ambiguity, choose the simplest design that gets a human from notification to
authenticated with minimal friction.

The product is built and designed for Nick—never teams, organizations, or
enterprise multi-tenancy. It is packaged for self-service monetization as a free
App Store app with a low-cost yearly subscription and Homebrew CLI so others
can use it if desired. Requests and callbacks stay end-to-end encrypted so the
hosted relay never reads credentials or OAuth traffic, and the source remains
available for inspection.
