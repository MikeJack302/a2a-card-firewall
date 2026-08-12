# A2A Card Firewall

[![CI](https://github.com/MikeJack302/a2a-card-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/MikeJack302/a2a-card-firewall/actions/workflows/ci.yml)
[![A2A 1.0](https://img.shields.io/badge/A2A-1.0-47d7ac)](https://a2a-protocol.org/latest/specification/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)

An offline, dependency-free security and capability-drift gate for [Agent2Agent (A2A) 1.0](https://a2a-protocol.org/latest/specification/) Agent Cards.

A2A Agent Cards are executable discovery metadata: clients use them to choose endpoints, protocol bindings, skills, extensions, and authentication. A syntactically valid card can still point at localhost, expose a credential, add an anonymous auth alternative, smuggle prompt-like instructions into descriptions, or silently expand what an agent can do. A2A Card Firewall makes those changes visible before deployment.

## What it catches

- Missing and malformed A2A 1.0 fields, interfaces, MIME modes, skills, and security objects
- Plain HTTP, embedded URL credentials, local/private/reserved IPs, single-label hosts, and host-allowlist violations
- Missing authentication, anonymous alternatives, undeclared schemes, query/cookie API keys, Basic auth, and malformed OAuth/OIDC metadata
- Unknown required extensions and unauthenticated push-notification or extended-card capabilities
- Credential-like text and common prompt-injection phrases in untrusted descriptions and examples
- Missing or malformed JWS structures, unprotected `kid`, `none`/unapproved algorithms, and short signature values
- Baseline drift in endpoints, skills, capabilities, required extensions, signatures, auth alternatives, OAuth scopes, and skill-level security
- Card content changes that do not update the agent's own version

It emits deterministic JSON, a self-contained HTML report, and SARIF 2.1.0 for code-scanning pipelines.

## Why now

The latest A2A specification defines Agent Cards as the discovery surface for identity, interfaces, skills, and authentication. It requires production HTTP transports to use HTTPS, defines authenticated extended cards, and supports JWS signatures over JCS-canonicalized cards. The official [Agent Discovery guide](https://github.com/a2aproject/A2A/blob/main/docs/topics/agent-discovery.md) recommends protecting sensitive cards and obtaining credentials out-of-band rather than embedding static secrets. The official [A2A samples](https://github.com/a2aproject/a2a-samples) also warn that card fields are untrusted input and need secure handling.

This project turns those design constraints into a small release gate. It is intentionally stricter than the base specification where policy demands it—for example, A2A signatures are optional in the protocol, while `require_signatures` can make them mandatory in your environment.

## Quick start

Windows PowerShell:

```powershell
git clone https://github.com/MikeJack302/a2a-card-firewall.git
cd a2a-card-firewall
py -m pip install .

a2a-card-firewall examples/risky-card.json `
  --baseline examples/baseline-card.json `
  --policy examples/policy.json `
  --json-output audit.json `
  --sarif-output audit.sarif `
  --output audit.html `
  --no-fail
```

Linux and WSL2:

```bash
python3 -m pip install .
a2a-card-firewall examples/risky-card.json \
  --baseline examples/baseline-card.json \
  --policy examples/policy.json \
  --json-output audit.json \
  --sarif-output audit.sarif \
  --output audit.html \
  --no-fail
```

The bundled baseline passes with no blocking findings. The deliberately risky card fails and exercises endpoint, credential, authentication, prompt-injection, signature, extension, and drift checks. Remove `--no-fail` in CI; a policy failure then exits with code `2`.

## Policy

```json
{
  "allowed_hosts": ["agents.example.com", "*.agents.example.com"],
  "allowed_protocol_versions": ["1.0"],
  "allowed_bindings": ["JSONRPC", "HTTP+JSON", "GRPC"],
  "allowed_required_extensions": ["https://extensions.example.com/audit/v1"],
  "allowed_signature_algorithms": ["ES256", "ES384", "EdDSA", "PS256", "RS256"],
  "allow_private_networks": false,
  "allow_http": false,
  "require_security": true,
  "require_signatures": true,
  "require_signature_kid": true,
  "block_prompt_injection": true,
  "allow_new_skills": false,
  "max_skills": 10,
  "max_description_chars": 1000
}
```

Host patterns are exact names or a leading wildcard such as `*.agents.example.com`; the wildcard does not match the apex domain. An empty `allowed_hosts` list disables the host allowlist, but private-network checks still apply unless explicitly disabled.

`allowed_required_extensions` applies only to extensions with `required: true`. Optional extensions remain visible in the fingerprint and drift comparison without needing an allowlist entry.

`allow_new_skills` downgrades a new-skill drift finding from `high` to `low`; all other validation still runs on the new skill.

## Drift semantics

Pass the previously approved card with `--baseline`. The firewall compares security-relevant inventory rather than a text diff:

| Change | Default severity |
| --- | --- |
| Remove card or skill authentication | Critical |
| Add anonymous auth alternative | Critical |
| Remove a declared security scheme | Critical |
| Add endpoint, skill, capability, required extension, or auth alternative | High |
| Remove OAuth/OIDC scopes | High |
| Remove all signatures | High |
| Change card content without changing `version` | High |
| Remove a skill | Medium |
| Change the declared agent version | Low |

Security requirement entries are alternatives (logical OR), while schemes inside one entry are combined requirements (logical AND). Adding an alternative can therefore weaken authentication even when the new scheme looks strong; the firewall requires review.

## CI example

```yaml
- name: Gate A2A Agent Card
  run: >-
    a2a-card-firewall deploy/agent-card.json
    --baseline approved/agent-card.json
    --policy security/a2a-policy.json
    --json-output a2a-audit.json
    --sarif-output a2a-audit.sarif
    --output a2a-audit.html
```

Exit behavior:

| Result | Exit code |
| --- | ---: |
| No critical/high findings | `0` |
| One or more critical/high findings | `2` |
| `--no-fail` supplied | `0` after a completed audit |
| Invalid input/configuration | argparse error |

The risk score is an explanatory 0–100 sum (`critical=25`, `high=12`, `medium=5`, `low=1`). The verdict is not score-threshold based: any critical or high finding fails closed.

## Trust boundary

This is a static preflight firewall, not an identity authority or network scanner.

- It never fetches an Agent Card, resolves DNS, opens an endpoint, validates TLS, or proves that a host is controlled by the named provider.
- Private-network checks classify literal hosts. They cannot detect DNS rebinding, split-horizon DNS, proxy behavior, redirects, or runtime SSRF.
- JWS checks are structural and policy-based only. The core does not implement RFC 8785 JCS or cryptographically verify a signature against a trusted JWKS/certificate.
- Prompt-injection and credential detectors are conservative regular expressions. They can produce false positives and false negatives; card text remains untrusted even when no pattern matches.
- Unknown card fields are ignored for forward compatibility, as recommended by A2A. Add policy rules before relying on a new field for authorization.
- The baseline must itself be trusted and version controlled. Comparing against a compromised baseline only proves consistency with that baseline.
- Findings redact detected credential values, but hostnames, skill IDs, extension URIs, and JSON paths appear in reports.

Use cryptographic verification, DNS/TLS controls, sandboxing, runtime authorization, and egress enforcement alongside this gate.

## Development

```bash
python -m unittest discover -s tests -v
python -m compileall -q a2afirewall
```

The runtime has no third-party dependencies and supports Python 3.11+ on Windows, Linux, and WSL2. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
