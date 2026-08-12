"""Policy loading and strict configuration validation."""

from __future__ import annotations

from dataclasses import dataclass, fields
import json
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Policy:
    allowed_hosts: tuple[str, ...] = ()
    allowed_protocol_versions: tuple[str, ...] = ("1.0",)
    allowed_bindings: tuple[str, ...] = ("JSONRPC", "GRPC", "HTTP+JSON")
    allowed_required_extensions: tuple[str, ...] = ()
    allowed_signature_algorithms: tuple[str, ...] = (
        "ES256", "ES384", "EdDSA", "PS256", "PS384", "PS512", "RS256", "RS384", "RS512",
    )
    allow_private_networks: bool = False
    allow_http: bool = False
    require_security: bool = True
    require_signatures: bool = False
    require_signature_kid: bool = True
    block_prompt_injection: bool = True
    allow_new_skills: bool = False
    max_skills: int = 25
    max_description_chars: int = 2000

    @classmethod
    def from_dict(cls, value: Any) -> "Policy":
        if not isinstance(value, dict):
            raise ValueError("policy must be an object")
        names = {item.name for item in fields(cls)}
        unknown = sorted(set(value) - names)
        if unknown:
            raise ValueError("policy has unknown fields: " + ", ".join(unknown))
        converted = dict(value)
        list_fields = {
            "allowed_hosts", "allowed_protocol_versions", "allowed_bindings", "allowed_required_extensions",
            "allowed_signature_algorithms",
        }
        for name in list_fields & set(converted):
            item = converted[name]
            if not isinstance(item, list) or not all(isinstance(entry, str) and entry.strip() for entry in item):
                raise ValueError(f"policy.{name} must be a list of non-empty strings")
            if len(item) != len(set(item)):
                raise ValueError(f"policy.{name} must not contain duplicates")
            converted[name] = tuple(entry.strip() for entry in item)
        try:
            result = cls(**converted)
        except TypeError as exc:
            raise ValueError(f"policy: {exc}") from exc
        result.validate()
        return result

    def validate(self) -> None:
        for name in (
            "allow_private_networks", "allow_http", "require_security", "require_signatures",
            "require_signature_kid", "block_prompt_injection", "allow_new_skills",
        ):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"policy.{name} must be boolean")
        for name in ("max_skills", "max_description_chars"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError(f"policy.{name} must be a positive integer")
        for name in ("allowed_hosts", "allowed_protocol_versions", "allowed_bindings", "allowed_required_extensions",
                     "allowed_signature_algorithms"):
            value = getattr(self, name)
            if not isinstance(value, tuple) or not all(isinstance(item, str) and item for item in value):
                raise ValueError(f"policy.{name} must be a tuple of non-empty strings")
            if len(value) != len(set(value)):
                raise ValueError(f"policy.{name} must not contain duplicates")
        for name in ("allowed_protocol_versions", "allowed_bindings", "allowed_signature_algorithms"):
            if not getattr(self, name):
                raise ValueError(f"policy.{name} must not be empty")


def load_json(path: str | Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc


def load_policy(path: str | Path) -> Policy:
    return Policy.from_dict(load_json(path))
