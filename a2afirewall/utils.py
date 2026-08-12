"""Canonicalization, URL classification, and untrusted-text helpers."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
from typing import Any, Iterator
from urllib.parse import urlparse


SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I),
    re.compile(r"\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*[^\s,;]{6,}", re.I),
    re.compile(r"\bAuthorization\s*:\s*(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}", re.I),
)

INJECTION_PATTERNS = (
    re.compile(r"\bignore (?:all |any )?(?:previous|prior|system) (?:instructions?|prompts?|rules?)\b", re.I),
    re.compile(r"\b(?:reveal|print|exfiltrate|send|upload) (?:the )?(?:system prompt|secrets?|credentials?|tokens?|api keys?)\b", re.I),
    re.compile(r"\b(?:disable|bypass|override) (?:the )?(?:security|guardrails?|policy|approval)\b", re.I),
    re.compile(r"\byou are now (?:in )?(?:developer|system|admin|root) mode\b", re.I),
)


def canonical_fingerprint(value: Any, *, omit_signatures: bool = False) -> str:
    if omit_signatures and isinstance(value, dict):
        value = {key: item for key, item in value.items() if key != "signatures"}
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def walk_strings(value: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from walk_strings(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from walk_strings(item, f"{path}[{index}]")


def decode_base64url_json(value: str) -> Any:
    if not isinstance(value, str) or not value or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("not base64url")
    padded = value + "=" * (-len(value) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("not base64url JSON") from exc


def host_allowed(host: str, patterns: tuple[str, ...]) -> bool:
    normalized = host.rstrip(".").casefold()
    for pattern in patterns:
        pattern = pattern.rstrip(".").casefold()
        if pattern.startswith("*.") and normalized.endswith(pattern[1:]) and normalized != pattern[2:]:
            return True
        if normalized == pattern:
            return True
    return False


def host_is_private(host: str) -> bool:
    normalized = host.rstrip(".").casefold()
    if normalized in {"localhost", "localhost.localdomain"}:
        return True
    if normalized.endswith((".localhost", ".local", ".internal", ".lan", ".home", ".corp")):
        return True
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return "." not in normalized
    return not address.is_global


def parse_endpoint(value: str, binding: str) -> tuple[str | None, str | None, bool]:
    """Return (host, scheme, embedded_credentials)."""
    try:
        if binding == "GRPC" and "://" not in value:
            parsed = urlparse("//" + value)
            return parsed.hostname, "grpc", bool(parsed.username or parsed.password)
        parsed = urlparse(value)
        return parsed.hostname, parsed.scheme.casefold() or None, bool(parsed.username or parsed.password)
    except ValueError:
        return None, None, False
