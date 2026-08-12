# Security policy

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting for this repository. Do not place real Agent Cards, credentials, internal hosts, private skill descriptions, or unpublished security findings in a public issue.

## Data handling

A2A Card Firewall runs locally and makes no network requests. It does not include the raw card in JSON, SARIF, or HTML output. Findings may include hostnames, extension URIs, skill IDs, scheme names, and JSON paths; detected credential-like values are redacted from messages.

The files under `examples/` contain documentation-only placeholder strings, not working credentials or cryptographic signatures.

The firewall does not cryptographically authenticate JWS signatures, resolve DNS, validate certificates, follow redirects, or prevent runtime SSRF. Treat its output as one pre-deployment control, not a substitute for runtime authorization, network isolation, egress policy, signature verification, or incident monitoring.
