# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private
[**Report a vulnerability**](https://github.com/VishwakSai1805/revenant/security/advisories/new)
form instead. Include what you found, how to reproduce it and what an attacker could do with it.

You can expect an acknowledgement within a week. This is a personal project maintained by one
student, so fixes may take longer; you'll be credited in the release notes unless you'd rather
not be.

## Supported versions

Only the latest release receives fixes.

## Scope

In scope: the agent, the Android app, the web client, the relay schema and the protocol.
The design and its known limits are documented in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
and [docs/PROTOCOL.md](docs/PROTOCOL.md); issues already listed there as accepted risks are
still welcome if you can show they're worse than described.

Out of scope: attacks that need an already-compromised laptop or phone, denial of service
against the shared relay (self-hosting is the mitigation), and social engineering.
