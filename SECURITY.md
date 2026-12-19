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

## Export Classification Notice (EAR)

Public Sign (`_pubsign`) uses public-key digital signatures (Ed25519 / RFC 9421) solely for HTTP message authentication and data integrity, with zero confidentiality encryption. All reference source code is publicly available under Apache-2.0 and is not subject to the U.S. Export Administration Regulations (EAR) pursuant to 15 CFR 734.3(b)(3) and 15 CFR 742.15(b).
