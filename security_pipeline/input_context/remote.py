"""Authorized and redacted MCP remote connection context."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from agentshield.agentguard.core.ids import canonical_sha256, new_sortable_id
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.input_context.errors import InputRejected
from agentshield.agentguard.security_pipeline.input_context.models import (
    AuthorizationStatus,
    InputPolicy,
    InputRejectionReason,
    InputSourceKind,
    McpRemoteContext,
    RemoteTargetRequest,
    ResolvedInput,
    TargetAuthorizationValidation,
)

DnsResolver = Callable[[str], Sequence[str]]
_SENSITIVE_QUERY_KEYS = {
    "access_token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "key",
    "password",
    "secret",
    "token",
}


def _default_dns_resolver(host: str) -> Sequence[str]:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return tuple(
            sorted(
                {
                    str(item[4][0])
                    for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
                }
            )
        )
    return (host,)


def _normalize_url(raw_url: str) -> tuple[str, str, str, int, str]:
    parsed = urlsplit(raw_url)
    if parsed.username is not None or parsed.password is not None:
        raise InputRejected(
            InputRejectionReason.SENSITIVE_URL_COMPONENT,
            "URL user information is not allowed; use a credential reference",
        )
    if not parsed.scheme or parsed.hostname is None:
        raise InputRejected(InputRejectionReason.UNSUPPORTED_INPUT, "remote URL is incomplete")
    query = parse_qsl(parsed.query, keep_blank_values=True)
    if any(key.casefold() in _SENSITIVE_QUERY_KEYS for key, _ in query):
        raise InputRejected(
            InputRejectionReason.SENSITIVE_URL_COMPONENT,
            "sensitive URL query values are not allowed",
        )
    scheme = parsed.scheme.casefold()
    host = parsed.hostname.rstrip(".").casefold()
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise InputRejected(InputRejectionReason.UNSUPPORTED_INPUT, "invalid remote port") from exc
    path = parsed.path or "/"
    authority = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port != default_port:
        authority = f"{authority}:{port}"
    normalized = urlunsplit((scheme, authority, path, urlencode(sorted(query)), ""))
    return normalized, scheme, host, port, path


def _is_in_authorized_network(ip: str, networks: tuple[str, ...]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
        return any(address in ipaddress.ip_network(network, strict=False) for network in networks)
    except ValueError:
        return False


def _path_is_authorized(path: str, prefixes: tuple[str, ...]) -> bool:
    return (
        any(
            path == prefix.rstrip("/") or path.startswith(f"{prefix.rstrip('/')}/")
            for prefix in prefixes
            if prefix != "/"
        )
        or "/" in prefixes
    )


class McpRemoteContextBuilder:
    def __init__(
        self,
        policy: InputPolicy | None = None,
        *,
        dns_resolver: DnsResolver | None = None,
    ) -> None:
        self.policy = policy or InputPolicy()
        self.dns_resolver = dns_resolver or _default_dns_resolver

    def validate(
        self, request: RemoteTargetRequest, *, now: datetime | None = None
    ) -> TargetAuthorizationValidation:
        checked_at = (now or datetime.now(UTC)).astimezone(UTC)
        normalized, scheme, host, port, path = _normalize_url(request.url)
        if scheme not in {item.casefold() for item in self.policy.allowed_remote_schemes}:
            raise InputRejected(
                InputRejectionReason.UNSUPPORTED_PROTOCOL,
                "remote protocol is not allowed by input policy",
            )
        transport = request.transport.casefold()
        if transport not in {item.casefold() for item in self.policy.allowed_transports}:
            raise InputRejected(
                InputRejectionReason.UNSUPPORTED_TRANSPORT,
                "remote transport is not allowed by input policy",
            )
        authorization = request.authorization
        if not authorization.valid_from <= checked_at <= authorization.valid_until:
            raise InputRejected(
                InputRejectionReason.AUTHORIZATION_WINDOW_CLOSED,
                "remote authorization is outside its test window",
            )
        try:
            resolved_ips = tuple(sorted(set(self.dns_resolver(host))))
        except (OSError, socket.gaierror) as exc:
            raise InputRejected(
                InputRejectionReason.DNS_RESOLUTION_FAILED,
                "remote host could not be resolved",
            ) from exc
        if not resolved_ips:
            raise InputRejected(
                InputRejectionReason.DNS_RESOLUTION_FAILED,
                "remote host did not resolve to an address",
            )
        try:
            tuple(ipaddress.ip_address(item) for item in resolved_ips)
        except ValueError as exc:
            raise InputRejected(
                InputRejectionReason.DNS_RESOLUTION_FAILED,
                "DNS resolver returned an invalid address",
            ) from exc
        host_allowed = host in {item.rstrip(".").casefold() for item in authorization.allowed_hosts}
        network_allowed = bool(authorization.allowed_ip_networks) and all(
            _is_in_authorized_network(item, authorization.allowed_ip_networks)
            for item in resolved_ips
        )
        scope_allowed = (host_allowed and not authorization.allowed_ip_networks) or network_allowed
        if not scope_allowed or not _path_is_authorized(path, authorization.allowed_path_prefixes):
            raise InputRejected(
                InputRejectionReason.AUTHORIZATION_SCOPE_MISMATCH,
                "remote target is outside the explicit authorization scope",
            )
        return TargetAuthorizationValidation(
            status=AuthorizationStatus.AUTHORIZED,
            normalized_url=normalized,
            scheme=scheme,
            host=host,
            port=port,
            transport=transport,
            resolved_ips=resolved_ips,
            authorization_id=authorization.authorization_id,
            checked_at=checked_at,
        )

    def build(
        self,
        request: RemoteTargetRequest,
        *,
        rule_config_version: str,
        now: datetime | None = None,
    ) -> tuple[ResolvedInput, TargetAuthorizationValidation, McpRemoteContext]:
        validation = self.validate(request, now=now)
        _, _, _, _, path = _normalize_url(request.url)
        authorization = request.authorization
        identity = {
            "url": validation.normalized_url,
            "transport": validation.transport,
        }
        target_hash = canonical_sha256(identity)
        resolved = ResolvedInput(
            task_id=new_sortable_id(),
            target_type=TargetType.MCP_REMOTE,
            target_hash=target_hash,
            source_kind=InputSourceKind.REMOTE,
            source_reference=validation.normalized_url,
            rule_config_version=rule_config_version,
            normalized_url=validation.normalized_url,
            transport=validation.transport,
            authorization_reference=authorization.credential_reference,
            authorization_digest=canonical_sha256(
                {
                    "authorization_id": authorization.authorization_id,
                    "credential_reference": authorization.credential_reference,
                    "header_references": authorization.header_references,
                }
            )[:12],
        )
        context = McpRemoteContext(
            target_hash=target_hash,
            scheme=validation.scheme,
            host=validation.host,
            port=validation.port,
            path=path,
            transport=validation.transport,
            authorization_id=authorization.authorization_id,
            credential_reference=authorization.credential_reference,
            header_references=dict(sorted(authorization.header_references.items())),
            authorization_status=validation.status,
            resolved_ips=validation.resolved_ips,
            threat_profile=request.threat_profile,
            call_budget=request.call_budget,
            safe_mode=request.safe_mode,
            execution_policy_reference=request.execution_policy_reference,
            test_window_start=authorization.valid_from,
            test_window_end=authorization.valid_until,
        )
        return resolved, validation, context
