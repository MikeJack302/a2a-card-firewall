"""Security-relevant capability drift between Agent Card snapshots."""

from __future__ import annotations

import json
from typing import Any

from .model import Policy
from .utils import canonical_fingerprint, parse_endpoint


def audit_drift(baseline: dict[str, Any], current: dict[str, Any], policy: Policy) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    before_content = canonical_fingerprint(baseline, omit_signatures=True)
    after_content = canonical_fingerprint(current, omit_signatures=True)
    old_version = baseline.get("version")
    new_version = current.get("version")
    if before_content != after_content and old_version == new_version:
        findings.append(_finding("drift.unversioned_change", "high", "$.version",
                                 "Agent Card content changed without changing the agent version."))
    elif old_version != new_version:
        findings.append(_finding("drift.version_changed", "low", "$.version",
                                 f"Agent version changed from {old_version!r} to {new_version!r}."))

    old_interfaces = _interface_keys(baseline)
    new_interfaces = _interface_keys(current)
    for key in sorted(new_interfaces - old_interfaces):
        binding, endpoint = key[0], key[1]
        host, _, _ = parse_endpoint(endpoint, binding)
        findings.append(_finding("drift.interface_added", "high", "$.supportedInterfaces",
                                 f"A new {binding!r} interface was added for host {host or '<invalid>'!r}."))
    for key in sorted(old_interfaces - new_interfaces):
        binding, endpoint = key[0], key[1]
        host, _, _ = parse_endpoint(endpoint, binding)
        findings.append(_finding("drift.interface_removed", "low", "$.supportedInterfaces",
                                 f"The {binding!r} interface for host {host or '<invalid>'!r} was removed."))

    old_schemes = _dict_keys(baseline.get("securitySchemes"))
    new_schemes = _dict_keys(current.get("securitySchemes"))
    for name in sorted(old_schemes - new_schemes):
        findings.append(_finding("drift.security_scheme_removed", "critical", "$.securitySchemes",
                                 f"Security scheme {name!r} was removed."))
    old_requirements = baseline.get("securityRequirements")
    new_requirements = current.get("securityRequirements")
    if _nonempty_list(old_requirements) and not _nonempty_list(new_requirements):
        findings.append(_finding("drift.security_removed", "critical", "$.securityRequirements",
                                 "Card-level security requirements were removed."))
    elif _nonempty_list(new_requirements) and any(item == {} for item in new_requirements):
        if not (_nonempty_list(old_requirements) and any(item == {} for item in old_requirements)):
            findings.append(_finding("drift.anonymous_access_added", "critical", "$.securityRequirements",
                                     "An anonymous security alternative was added."))
    old_options = _requirement_options(old_requirements)
    new_options = _requirement_options(new_requirements)
    for option in sorted(new_options - old_options):
        if option != "{}":
            findings.append(_finding("drift.security_alternative_added", "high", "$.securityRequirements",
                                     "A new accepted authentication alternative was added and requires review."))
    old_scopes = _scope_inventory(old_requirements)
    new_scopes = _scope_inventory(new_requirements)
    for scheme in sorted(old_scopes.keys() & new_scopes.keys()):
        removed = old_scopes[scheme] - new_scopes[scheme]
        if removed:
            findings.append(_finding("drift.security_scopes_removed", "high", "$.securityRequirements",
                                     f"Security scheme {scheme!r} no longer requires {len(removed)} previous scope(s)."))

    old_skills = _skill_ids(baseline)
    new_skills = _skill_ids(current)
    for skill in sorted(new_skills - old_skills):
        severity = "low" if policy.allow_new_skills else "high"
        findings.append(_finding("drift.skill_added", severity, "$.skills", f"Skill {skill!r} was added."))
    for skill in sorted(old_skills - new_skills):
        findings.append(_finding("drift.skill_removed", "medium", "$.skills", f"Skill {skill!r} was removed."))
    _audit_skill_security_drift(baseline, current, findings)

    for capability in ("pushNotifications", "extendedAgentCard"):
        if not _capability(baseline, capability) and _capability(current, capability):
            findings.append(_finding("drift.capability_enabled", "high", f"$.capabilities.{capability}",
                                     f"Capability {capability!r} was enabled."))

    for uri in sorted(_required_extensions(current) - _required_extensions(baseline)):
        findings.append(_finding("drift.required_extension_added", "high", "$.capabilities.extensions",
                                 f"Required extension {uri!r} was added."))
    if _nonempty_list(baseline.get("signatures")) and not _nonempty_list(current.get("signatures")):
        findings.append(_finding("drift.signatures_removed", "high", "$.signatures",
                                 "All Agent Card signatures were removed."))
    return findings


def _interface_keys(card: dict[str, Any]) -> set[tuple[str, str, str, str]]:
    result = set()
    interfaces = card.get("supportedInterfaces")
    if not isinstance(interfaces, list):
        return result
    for item in interfaces:
        if isinstance(item, dict) and all(isinstance(item.get(key), str) for key in ("protocolBinding", "url", "protocolVersion")):
            tenant = item.get("tenant", "")
            result.add((item["protocolBinding"], item["url"], item["protocolVersion"], tenant if isinstance(tenant, str) else ""))
    return result


def _skill_ids(card: dict[str, Any]) -> set[str]:
    skills = card.get("skills")
    if not isinstance(skills, list):
        return set()
    return {item["id"] for item in skills if isinstance(item, dict) and isinstance(item.get("id"), str)}


def _required_extensions(card: dict[str, Any]) -> set[str]:
    capabilities = card.get("capabilities")
    extensions = capabilities.get("extensions") if isinstance(capabilities, dict) else None
    if not isinstance(extensions, list):
        return set()
    return {item["uri"] for item in extensions
            if isinstance(item, dict) and item.get("required") is True and isinstance(item.get("uri"), str)}


def _capability(card: dict[str, Any], name: str) -> bool:
    capabilities = card.get("capabilities")
    return isinstance(capabilities, dict) and capabilities.get(name) is True


def _dict_keys(value: Any) -> set[str]:
    return set(value) if isinstance(value, dict) else set()


def _nonempty_list(value: Any) -> bool:
    return isinstance(value, list) and bool(value)


def _requirement_options(value: Any) -> set[str]:
    if not isinstance(value, list):
        return set()
    return {json.dumps(item, sort_keys=True, separators=(",", ":")) for item in value if isinstance(item, dict)}


def _scope_inventory(value: Any) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    if not isinstance(value, list):
        return result
    for option in value:
        if not isinstance(option, dict):
            continue
        for scheme, scopes in option.items():
            if isinstance(scheme, str) and isinstance(scopes, list):
                result.setdefault(scheme, set()).update(scope for scope in scopes if isinstance(scope, str))
    return result


def _skill_map(card: dict[str, Any]) -> dict[str, dict[str, Any]]:
    skills = card.get("skills")
    if not isinstance(skills, list):
        return {}
    return {item["id"]: item for item in skills
            if isinstance(item, dict) and isinstance(item.get("id"), str)}


def _audit_skill_security_drift(baseline: dict[str, Any], current: dict[str, Any],
                                findings: list[dict[str, str]]) -> None:
    old_skills = _skill_map(baseline)
    new_skills = _skill_map(current)
    for skill_id in sorted(set(old_skills) & set(new_skills)):
        old = old_skills[skill_id].get("securityRequirements")
        new = new_skills[skill_id].get("securityRequirements")
        if _nonempty_list(old) and not _nonempty_list(new):
            findings.append(_finding("drift.skill_security_removed", "critical", "$.skills",
                                     f"Skill {skill_id!r} lost its security requirements."))
        elif _nonempty_list(new) and any(item == {} for item in new):
            if not (_nonempty_list(old) and any(item == {} for item in old)):
                findings.append(_finding("drift.skill_anonymous_added", "critical", "$.skills",
                                         f"Skill {skill_id!r} gained anonymous access."))


def _finding(rule_id: str, severity: str, location: str, message: str) -> dict[str, str]:
    return {"rule_id": rule_id, "severity": severity, "location": location, "message": message, "category": "drift"}
