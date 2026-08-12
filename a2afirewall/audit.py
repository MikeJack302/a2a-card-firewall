"""Deterministic A2A Agent Card security and conformance audit."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from .drift import audit_drift
from .model import Policy
from .utils import (
    INJECTION_PATTERNS, SECRET_PATTERNS, canonical_fingerprint, decode_base64url_json,
    host_allowed, host_is_private, parse_endpoint, walk_strings,
)


REQUIRED_FIELDS = {
    "name": str,
    "description": str,
    "supportedInterfaces": list,
    "version": str,
    "capabilities": dict,
    "defaultInputModes": list,
    "defaultOutputModes": list,
    "skills": list,
}
SCHEME_VARIANTS = {
    "apiKeySecurityScheme", "httpAuthSecurityScheme", "oauth2SecurityScheme",
    "openIdConnectSecurityScheme", "mtlsSecurityScheme",
}
CORE_BINDINGS = {"JSONRPC", "GRPC", "HTTP+JSON"}
MIME_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$")
BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def audit_card(card: Any, policy: Policy, *, baseline: Any | None = None) -> dict[str, Any]:
    if not isinstance(card, dict):
        raise ValueError("Agent Card must be a JSON object")
    if baseline is not None and not isinstance(baseline, dict):
        raise ValueError("baseline Agent Card must be a JSON object")
    policy.validate()
    findings: list[dict[str, str]] = []
    _audit_required(card, policy, findings)
    _audit_interfaces(card, policy, findings)
    _audit_capabilities(card, policy, findings)
    _audit_security(card, policy, findings)
    _audit_skills(card, policy, findings)
    _audit_signatures(card, policy, findings)
    _audit_auxiliary_urls(card, policy, findings)
    _audit_untrusted_text(card, policy, findings)
    if baseline is not None:
        findings.extend(audit_drift(baseline, card, policy))

    weights = {"critical": 25, "high": 12, "medium": 5, "low": 1}
    risk_score = min(100, sum(weights[item["severity"]] for item in findings))
    counts = {severity: sum(item["severity"] == severity for item in findings)
              for severity in ("critical", "high", "medium", "low")}
    blocking = counts["critical"] + counts["high"]
    inventory = _inventory(card)
    return {
        "verdict": "FAIL" if blocking else "PASS",
        "fingerprint": canonical_fingerprint(card),
        "content_fingerprint": canonical_fingerprint(card, omit_signatures=True),
        "summary": {
            "findings": len(findings), "blocking_findings": blocking, "risk_score": risk_score,
            "counts": counts, "interfaces": len(inventory["interfaces"]), "skills": len(inventory["skills"]),
            "security_schemes": len(inventory["security_schemes"]),
            "baseline_compared": baseline is not None,
        },
        "inventory": inventory,
        "findings": findings,
    }


def _audit_required(card: dict[str, Any], policy: Policy, findings: list[dict[str, str]]) -> None:
    for key, expected in REQUIRED_FIELDS.items():
        if key not in card:
            findings.append(_finding("schema.required", "critical", f"$.{key}", f"Required field {key!r} is missing."))
        elif not isinstance(card[key], expected) or expected is str and not card[key].strip():
            findings.append(_finding("schema.type", "critical", f"$.{key}", f"Field {key!r} has the wrong type or is empty."))
    description = card.get("description")
    if isinstance(description, str) and len(description) > policy.max_description_chars:
        findings.append(_finding("schema.description_too_long", "medium", "$.description",
                                 f"Description has {len(description)} characters; policy maximum is {policy.max_description_chars}."))
    for key in ("supportedInterfaces", "defaultInputModes", "defaultOutputModes", "skills"):
        if isinstance(card.get(key), list) and not card[key]:
            findings.append(_finding("schema.empty_required_array", "critical", f"$.{key}",
                                     f"Required array {key!r} must not be empty."))
    for key in ("defaultInputModes", "defaultOutputModes"):
        _audit_modes(card.get(key), f"$.{key}", findings)


def _audit_interfaces(card: dict[str, Any], policy: Policy, findings: list[dict[str, str]]) -> None:
    interfaces = card.get("supportedInterfaces")
    if not isinstance(interfaces, list):
        return
    seen: set[tuple[str, str, str, str]] = set()
    for index, item in enumerate(interfaces):
        location = f"$.supportedInterfaces[{index}]"
        if not isinstance(item, dict):
            findings.append(_finding("interface.type", "critical", location, "Interface must be an object."))
            continue
        values = {}
        for key in ("url", "protocolBinding", "protocolVersion"):
            value = item.get(key)
            if not isinstance(value, str) or not value.strip():
                findings.append(_finding("interface.required", "critical", f"{location}.{key}",
                                         f"Interface field {key!r} is required and must be a string."))
            else:
                values[key] = value.strip()
        tenant = item.get("tenant", "")
        if not isinstance(tenant, str):
            findings.append(_finding("interface.tenant_type", "high", f"{location}.tenant", "Tenant must be a string."))
            tenant = ""
        if len(values) != 3:
            continue
        binding, endpoint, version = values["protocolBinding"], values["url"], values["protocolVersion"]
        key = (binding, endpoint, version, tenant)
        if key in seen:
            findings.append(_finding("interface.duplicate", "medium", location, "Duplicate interface declaration."))
        seen.add(key)
        if binding not in policy.allowed_bindings:
            findings.append(_finding("interface.binding_denied", "high", f"{location}.protocolBinding",
                                     f"Binding {binding!r} is not allowed by policy."))
        if binding not in CORE_BINDINGS and "://" not in binding:
            findings.append(_finding("interface.custom_binding_not_uri", "medium", f"{location}.protocolBinding",
                                     "A custom protocol binding should be identified by a URI."))
        if version not in policy.allowed_protocol_versions:
            findings.append(_finding("interface.version_denied", "high", f"{location}.protocolVersion",
                                     f"Protocol version {version!r} is not allowed by policy."))
        host, scheme, credentials = parse_endpoint(endpoint, binding)
        if host is None:
            findings.append(_finding("interface.invalid_url", "critical", f"{location}.url",
                                     "Interface endpoint has no valid host."))
            continue
        if credentials:
            findings.append(_finding("interface.embedded_credentials", "critical", f"{location}.url",
                                     "Interface endpoint embeds user information or credentials."))
        if binding in {"JSONRPC", "HTTP+JSON"}:
            if scheme not in {"https", "http"}:
                findings.append(_finding("interface.invalid_http_url", "critical", f"{location}.url",
                                         "HTTP-based binding requires an absolute HTTP(S) URL."))
            elif scheme != "https" and not policy.allow_http:
                findings.append(_finding("interface.https_required", "high", f"{location}.url",
                                         "Production HTTP-based interfaces must use HTTPS."))
        if binding == "GRPC" and not _valid_grpc_endpoint(endpoint):
            findings.append(_finding("interface.invalid_grpc_address", "critical", f"{location}.url",
                                     "gRPC endpoint must use hostname:port or [IPv6]:port format."))
        if not policy.allow_private_networks and host_is_private(host):
            findings.append(_finding("interface.private_network", "critical", f"{location}.url",
                                     f"Interface host {host!r} is local, private, reserved, or single-label."))
        if policy.allowed_hosts and not host_allowed(host, policy.allowed_hosts):
            findings.append(_finding("interface.host_denied", "high", f"{location}.url",
                                     f"Interface host {host!r} is outside the host allowlist."))


def _audit_capabilities(card: dict[str, Any], policy: Policy, findings: list[dict[str, str]]) -> None:
    capabilities = card.get("capabilities")
    if not isinstance(capabilities, dict):
        return
    for name in ("streaming", "pushNotifications", "extendedAgentCard"):
        if name in capabilities and type(capabilities[name]) is not bool:
            findings.append(_finding("capability.type", "high", f"$.capabilities.{name}",
                                     f"Capability {name!r} must be boolean."))
    extensions = capabilities.get("extensions", [])
    if not isinstance(extensions, list):
        findings.append(_finding("extension.type", "high", "$.capabilities.extensions", "Extensions must be a list."))
        return
    seen = set()
    for index, extension in enumerate(extensions):
        location = f"$.capabilities.extensions[{index}]"
        if not isinstance(extension, dict):
            findings.append(_finding("extension.type", "high", location, "Extension must be an object."))
            continue
        uri = extension.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            findings.append(_finding("extension.uri_required", "high", f"{location}.uri", "Extension URI is required."))
            continue
        if uri in seen:
            findings.append(_finding("extension.duplicate", "medium", f"{location}.uri", "Duplicate extension URI."))
        seen.add(uri)
        try:
            parsed = urlparse(uri)
            valid_extension_uri = parsed.scheme == "https" and bool(parsed.netloc)
        except ValueError:
            valid_extension_uri = False
        if not valid_extension_uri:
            findings.append(_finding("extension.https_required", "high", f"{location}.uri",
                                     "Extension identifier should be an absolute HTTPS URI."))
        required = extension.get("required", False)
        if type(required) is not bool:
            findings.append(_finding("extension.required_type", "high", f"{location}.required",
                                     "Extension required flag must be boolean."))
        elif required and uri not in policy.allowed_required_extensions:
            findings.append(_finding("extension.required_not_allowed", "critical", f"{location}.uri",
                                     f"Required extension {uri!r} is not allowed by policy."))
    requirements = card.get("securityRequirements")
    has_security = isinstance(requirements, list) and bool(requirements) and not any(item == {} for item in requirements)
    for name in ("pushNotifications", "extendedAgentCard"):
        if capabilities.get(name) is True and not has_security:
            findings.append(_finding("capability.security_required", "high", f"$.capabilities.{name}",
                                     f"Capability {name!r} is enabled without non-anonymous card security requirements."))


def _audit_security(card: dict[str, Any], policy: Policy, findings: list[dict[str, str]]) -> None:
    schemes = card.get("securitySchemes")
    if schemes is None:
        schemes = {}
    if not isinstance(schemes, dict):
        findings.append(_finding("security.schemes_type", "critical", "$.securitySchemes",
                                 "Security schemes must be an object map."))
        schemes = {}
    for name, declaration in schemes.items():
        location = f"$.securitySchemes.{name}"
        if not isinstance(name, str) or not name:
            findings.append(_finding("security.scheme_name", "critical", "$.securitySchemes", "Scheme name must be non-empty."))
            continue
        if not isinstance(declaration, dict):
            findings.append(_finding("security.scheme_type", "critical", location, "Security scheme must be an object."))
            continue
        variants = SCHEME_VARIANTS & set(declaration)
        if len(variants) != 1:
            findings.append(_finding("security.scheme_oneof", "critical", location,
                                     "Security scheme must contain exactly one recognized scheme variant."))
            continue
        variant = next(iter(variants))
        detail = declaration[variant]
        if not isinstance(detail, dict):
            findings.append(_finding("security.scheme_detail", "critical", f"{location}.{variant}",
                                     "Security scheme detail must be an object."))
            continue
        _audit_scheme_detail(variant, detail, f"{location}.{variant}", findings)
    requirements = card.get("securityRequirements")
    if requirements is None:
        requirements = []
    if not isinstance(requirements, list):
        findings.append(_finding("security.requirements_type", "critical", "$.securityRequirements",
                                 "Security requirements must be a list."))
        requirements = []
    if policy.require_security and not requirements:
        findings.append(_finding("security.required", "critical", "$.securityRequirements",
                                 "Policy requires at least one card-level security requirement."))
    if schemes and not requirements:
        findings.append(_finding("security.schemes_unused", "medium", "$.securityRequirements",
                                 "Security schemes are declared but none are required."))
    for index, requirement in enumerate(requirements):
        _audit_requirement(requirement, schemes, f"$.securityRequirements[{index}]", findings)


def _audit_scheme_detail(variant: str, detail: dict[str, Any], location: str,
                         findings: list[dict[str, str]]) -> None:
    if variant == "apiKeySecurityScheme":
        if detail.get("location") not in {"query", "header", "cookie"} or not isinstance(detail.get("name"), str):
            findings.append(_finding("security.api_key_schema", "critical", location,
                                     "API key scheme requires a valid location and parameter name."))
        if detail.get("location") in {"query", "cookie"}:
            findings.append(_finding("security.api_key_exposure", "high", location,
                                     "Query or cookie API keys have elevated disclosure and replay risk."))
    elif variant == "httpAuthSecurityScheme":
        scheme = detail.get("scheme")
        if not isinstance(scheme, str) or not scheme:
            findings.append(_finding("security.http_auth_schema", "critical", location, "HTTP auth scheme name is required."))
        elif scheme.casefold() == "basic":
            findings.append(_finding("security.basic_auth", "high", location, "HTTP Basic authentication is not accepted by this firewall."))
    elif variant == "oauth2SecurityScheme":
        if not isinstance(detail.get("flows"), dict) or not detail["flows"]:
            findings.append(_finding("security.oauth_flows", "critical", location, "OAuth 2 scheme requires non-empty flows."))
        metadata = detail.get("oauth2MetadataUrl")
        if metadata is not None and not _is_https_url(metadata):
            findings.append(_finding("security.oauth_metadata_https", "high", f"{location}.oauth2MetadataUrl",
                                     "OAuth metadata URL must use HTTPS."))
    elif variant == "openIdConnectSecurityScheme":
        if not _is_https_url(detail.get("openIdConnectUrl")):
            findings.append(_finding("security.oidc_https", "high", f"{location}.openIdConnectUrl",
                                     "OpenID Connect discovery URL must use HTTPS."))


def _audit_requirement(requirement: Any, schemes: dict[str, Any], location: str,
                       findings: list[dict[str, str]]) -> None:
    if not isinstance(requirement, dict):
        findings.append(_finding("security.requirement_type", "critical", location, "Security requirement must be an object."))
        return
    if not requirement:
        findings.append(_finding("security.anonymous", "critical", location, "Empty requirement permits anonymous access."))
        return
    for name, scopes in requirement.items():
        if name not in schemes:
            findings.append(_finding("security.unknown_scheme", "critical", f"{location}.{name}",
                                     f"Requirement references undeclared security scheme {name!r}."))
        if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
            findings.append(_finding("security.scopes_type", "critical", f"{location}.{name}",
                                     "Security requirement scopes must be a list of strings."))


def _audit_skills(card: dict[str, Any], policy: Policy, findings: list[dict[str, str]]) -> None:
    skills = card.get("skills")
    if not isinstance(skills, list):
        return
    if len(skills) > policy.max_skills:
        findings.append(_finding("skill.limit", "high", "$.skills",
                                 f"Card declares {len(skills)} skills; policy maximum is {policy.max_skills}."))
    seen = set()
    schemes = card.get("securitySchemes") if isinstance(card.get("securitySchemes"), dict) else {}
    for index, skill in enumerate(skills):
        location = f"$.skills[{index}]"
        if not isinstance(skill, dict):
            findings.append(_finding("skill.type", "critical", location, "Skill must be an object."))
            continue
        for key, expected in (("id", str), ("name", str), ("description", str), ("tags", list)):
            if not isinstance(skill.get(key), expected) or expected is str and not skill.get(key, "").strip():
                findings.append(_finding("skill.required", "critical", f"{location}.{key}",
                                         f"Skill field {key!r} is required and has the wrong type or is empty."))
        identifier = skill.get("id")
        if isinstance(identifier, str):
            if identifier in seen:
                findings.append(_finding("skill.duplicate_id", "critical", f"{location}.id", f"Duplicate skill ID {identifier!r}."))
            seen.add(identifier)
        tags = skill.get("tags")
        if isinstance(tags, list) and (not tags or not all(isinstance(tag, str) and tag.strip() for tag in tags)):
            findings.append(_finding("skill.tags", "high", f"{location}.tags", "Skill tags must be a non-empty string list."))
        description = skill.get("description")
        if isinstance(description, str) and len(description) > policy.max_description_chars:
            findings.append(_finding("schema.description_too_long", "medium", f"{location}.description",
                                     f"Skill description exceeds {policy.max_description_chars} characters."))
        for key in ("inputModes", "outputModes"):
            if key in skill:
                _audit_modes(skill[key], f"{location}.{key}", findings)
        requirements = skill.get("securityRequirements")
        if requirements is not None:
            if not isinstance(requirements, list):
                findings.append(_finding("security.requirements_type", "critical", f"{location}.securityRequirements",
                                         "Skill security requirements must be a list."))
            else:
                for req_index, requirement in enumerate(requirements):
                    _audit_requirement(requirement, schemes, f"{location}.securityRequirements[{req_index}]", findings)


def _audit_signatures(card: dict[str, Any], policy: Policy, findings: list[dict[str, str]]) -> None:
    signatures = card.get("signatures")
    if signatures is None:
        signatures = []
    if not isinstance(signatures, list):
        findings.append(_finding("signature.type", "critical", "$.signatures", "Signatures must be a list."))
        return
    if policy.require_signatures and not signatures:
        findings.append(_finding("signature.required", "high", "$.signatures", "Policy requires at least one Agent Card signature."))
    for index, signature in enumerate(signatures):
        location = f"$.signatures[{index}]"
        if not isinstance(signature, dict):
            findings.append(_finding("signature.type", "critical", location, "Signature must be an object."))
            continue
        protected = signature.get("protected")
        encoded_signature = signature.get("signature")
        try:
            header = decode_base64url_json(protected)
        except ValueError:
            findings.append(_finding("signature.protected_invalid", "critical", f"{location}.protected",
                                     "Protected JWS header is not valid base64url JSON."))
            header = {}
        algorithm = header.get("alg") if isinstance(header, dict) else None
        if not isinstance(algorithm, str) or algorithm.casefold() == "none":
            findings.append(_finding("signature.algorithm", "critical", f"{location}.protected",
                                     "Protected JWS header requires a non-'none' algorithm."))
        elif algorithm not in policy.allowed_signature_algorithms:
            findings.append(_finding("signature.algorithm_denied", "high", f"{location}.protected",
                                     f"JWS algorithm {algorithm!r} is not allowed by policy."))
        unprotected = signature.get("header", {})
        if unprotected is not None and not isinstance(unprotected, dict):
            findings.append(_finding("signature.header_type", "high", f"{location}.header", "Unprotected JWS header must be an object."))
            unprotected = {}
        if policy.require_signature_kid and not (isinstance(header, dict) and header.get("kid")):
            findings.append(_finding("signature.kid_required", "high", f"{location}.protected",
                                     "Protected JWS header requires a key identifier (kid)."))
        if (not isinstance(encoded_signature, str) or len(encoded_signature) < 32
                or not BASE64URL_RE.fullmatch(encoded_signature)):
            findings.append(_finding("signature.value_invalid", "critical", f"{location}.signature",
                                     "JWS signature value must be base64url and at least 32 characters."))
        else:
            findings.append(_finding("signature.structural_only", "low", location,
                                     "Signature is structurally valid but cryptographic verification is outside this offline core."))


def _audit_auxiliary_urls(card: dict[str, Any], policy: Policy, findings: list[dict[str, str]]) -> None:
    provider = card.get("provider")
    if provider is not None:
        if not isinstance(provider, dict):
            findings.append(_finding("provider.type", "high", "$.provider", "Provider must be an object."))
        else:
            if not isinstance(provider.get("organization"), str) or not provider.get("organization", "").strip():
                findings.append(_finding("provider.organization", "high", "$.provider.organization", "Provider organization is required."))
            _audit_public_url(provider.get("url"), "$.provider.url", policy, findings)
    for key in ("documentationUrl", "iconUrl"):
        if key in card:
            _audit_public_url(card[key], f"$.{key}", policy, findings)


def _audit_public_url(value: Any, location: str, policy: Policy, findings: list[dict[str, str]]) -> None:
    if not isinstance(value, str):
        findings.append(_finding("url.type", "high", location, "URL must be a string."))
        return
    try:
        parsed = urlparse(value)
        valid = parsed.scheme == "https" and bool(parsed.hostname)
    except ValueError:
        valid = False
        parsed = None
    if not valid:
        findings.append(_finding("url.https_required", "high", location, "Public metadata URL must be absolute HTTPS."))
        return
    assert parsed is not None
    if parsed.username or parsed.password:
        findings.append(_finding("url.embedded_credentials", "critical", location, "URL embeds credentials."))
    if not policy.allow_private_networks and host_is_private(parsed.hostname):
        findings.append(_finding("url.private_network", "high", location, f"Metadata URL host {parsed.hostname!r} is not public."))


def _audit_untrusted_text(card: dict[str, Any], policy: Policy, findings: list[dict[str, str]]) -> None:
    for path, value in walk_strings(card):
        if any(pattern.search(value) for pattern in SECRET_PATTERNS):
            findings.append(_finding("secret.embedded", "critical", path,
                                     "A value resembles an embedded credential or private key; the value is redacted from this report."))
    if not policy.block_prompt_injection:
        return
    for path, value in _descriptive_strings(card):
        if any(pattern.search(value) for pattern in INJECTION_PATTERNS):
            findings.append(_finding("content.prompt_injection", "high", path,
                                     "Untrusted descriptive content matches a prompt-injection pattern."))


def _descriptive_strings(card: dict[str, Any]):
    if isinstance(card.get("description"), str):
        yield "$.description", card["description"]
    skills = card.get("skills")
    if isinstance(skills, list):
        for index, skill in enumerate(skills):
            if not isinstance(skill, dict):
                continue
            if isinstance(skill.get("description"), str):
                yield f"$.skills[{index}].description", skill["description"]
            examples = skill.get("examples")
            if isinstance(examples, list):
                for example_index, example in enumerate(examples):
                    if isinstance(example, str):
                        yield f"$.skills[{index}].examples[{example_index}]", example
    capabilities = card.get("capabilities")
    extensions = capabilities.get("extensions") if isinstance(capabilities, dict) else None
    if isinstance(extensions, list):
        for index, extension in enumerate(extensions):
            if isinstance(extension, dict) and isinstance(extension.get("description"), str):
                yield f"$.capabilities.extensions[{index}].description", extension["description"]


def _audit_modes(value: Any, location: str, findings: list[dict[str, str]]) -> None:
    if not isinstance(value, list) or not value or not all(isinstance(item, str) and item for item in value):
        findings.append(_finding("media.type", "high", location, "Media modes must be a non-empty string list."))
        return
    if len(value) != len(set(value)):
        findings.append(_finding("media.duplicate", "medium", location, "Media modes contain duplicates."))
    for index, item in enumerate(value):
        if not MIME_RE.fullmatch(item):
            findings.append(_finding("media.invalid", "medium", f"{location}[{index}]", f"Media mode {item!r} is not a MIME type."))


def _valid_grpc_endpoint(value: str) -> bool:
    if "://" in value:
        return False
    try:
        parsed = urlparse("//" + value)
        return bool(parsed.hostname) and parsed.port is not None and 1 <= parsed.port <= 65535
    except ValueError:
        return False


def _is_https_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = urlparse(value)
        return parsed.scheme == "https" and bool(parsed.netloc)
    except ValueError:
        return False


def _inventory(card: dict[str, Any]) -> dict[str, Any]:
    interfaces = []
    for item in card.get("supportedInterfaces", []) if isinstance(card.get("supportedInterfaces"), list) else []:
        if isinstance(item, dict):
            binding, endpoint = item.get("protocolBinding"), item.get("url")
            if isinstance(binding, str) and isinstance(endpoint, str):
                host, _, _ = parse_endpoint(endpoint, binding)
                interfaces.append({"binding": binding, "host": host, "protocol_version": item.get("protocolVersion")})
    skills = [item.get("id") for item in card.get("skills", [])
              if isinstance(item, dict) and isinstance(item.get("id"), str)] if isinstance(card.get("skills"), list) else []
    schemes = sorted(card.get("securitySchemes")) if isinstance(card.get("securitySchemes"), dict) else []
    return {"name": card.get("name"), "version": card.get("version"), "interfaces": interfaces,
            "skills": skills, "security_schemes": schemes}


def _finding(rule_id: str, severity: str, location: str, message: str) -> dict[str, str]:
    return {"rule_id": rule_id, "severity": severity, "location": location, "message": message, "category": "audit"}
