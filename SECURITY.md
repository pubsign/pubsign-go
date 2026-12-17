# Security Policy

## Reporting a Vulnerability

Report security issues in the `_pubsign` specification, conformance vectors, or reference packages privately to `security@pubsign.org`.

Do not open public GitHub issues for suspected cryptographic flaws, parser bypasses, or DNSSEC downgrade issues.

## Response Targets

- Acknowledgement within 48 hours.
- Initial assessment and remediation plan within 7 days.
- Coordinated disclosure with credit upon fix release.

## Scope

In scope:
- `SPEC.md` and `conformance/vectors.json`
- `packages/pubsign-js`
- `packages/pubsign-py`
- `https://pubsign.org` and `/.well-known/pubsign`
- `https://docs.pubsign.org`
- `https://mcp.pubsign.org`
- `https://status.pubsign.org`

Out of scope:
- Third-party domain operators that publish misconfigured `_pubsign` records.
- Automated volumetric denial-of-service testing against public edge endpoints.

## Safe Harbor

Trooth, LLC authorizes good-faith security research conducted in accordance with this policy and our RFC 9116 disclosure file (`https://pubsign.org/.well-known/security.txt`). We will not pursue legal action against researchers who avoid accessing other users' data, avoid service disruption, and report findings promptly to `security@pubsign.org`.
