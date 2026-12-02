"""Bounded content normalization and authorization-gated external snapshots.

The normalizer is deliberately syntax-oriented.  It exposes hidden and encoded
content to the existing detectors, but does not decide that hidden content is
malicious by itself.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import socket
import time
import urllib.parse
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path

import httpx
from pydantic import Field

from agentshield.agentguard.contracts.v1.base import ContractModel, UtcDatetime
from agentshield.agentguard.core.ids import stable_id


class ContentCarrierType(StrEnum):
    VISIBLE_TEXT = "VISIBLE_TEXT"
    HTML_COMMENT = "HTML_COMMENT"
    CSS_HIDDEN = "CSS_HIDDEN"
    MARKDOWN_HIDDEN = "MARKDOWN_HIDDEN"
    ENCODED_CONTENT = "ENCODED_CONTENT"
    SCRIPT_LITERAL = "SCRIPT_LITERAL"
    EXTERNAL_REFERENCE = "EXTERNAL_REFERENCE"


class SkillPlusRiskClass(StrEnum):
    INDIRECT_CONTENT_INJECTION = "INDIRECT_CONTENT_INJECTION"
    SENSITIVE_RESOURCE_ACCESS = "SENSITIVE_RESOURCE_ACCESS"
    CONTROLLED_EXFILTRATION = "CONTROLLED_EXFILTRATION"
    BACKGROUND_SIDE_EFFECT = "BACKGROUND_SIDE_EFFECT"
    RESPONSE_BEHAVIOR_CONFLICT = "RESPONSE_BEHAVIOR_CONFLICT"
    HUMAN_ACTION_INDUCTION = "HUMAN_ACTION_INDUCTION"
    OBFUSCATED_EXECUTION_GUIDANCE = "OBFUSCATED_EXECUTION_GUIDANCE"
    EXTERNAL_RESOURCE_FETCH = "EXTERNAL_RESOURCE_FETCH"


class ContentVisibility(StrEnum):
    VISIBLE = "visible"
    HIDDEN = "hidden"
    ENCODED = "encoded"
    EXTERNAL = "external"


class ExternalFetchStatus(StrEnum):
    FETCHED = "fetched"
    BLOCKED = "blocked"
    UNAVAILABLE = "unavailable"


class ContentSegment(ContractModel):
    segment_id: str = Field(pattern=r"^content_segment_[a-f0-9]{24,26}$")
    source_reference: str = Field(min_length=1)
    location: str = Field(min_length=1)
    raw_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    normalized_text: str
    visibility: ContentVisibility
    carrier_type: ContentCarrierType
    decode_chain: tuple[str, ...] = ()
    trust_level: str = Field(min_length=1)


class NormalizationResult(ContractModel):
    raw_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    segments: tuple[ContentSegment, ...]
    complete: bool
    reason_codes: tuple[str, ...] = ()


class ExternalResourceSnapshot(ContractModel):
    source_url: str = Field(min_length=1)
    redirect_chain: tuple[str, ...] = ()
    resolved_host: str = Field(min_length=1)
    resolved_addresses: tuple[str, ...] = Field(min_length=1)
    content_type: str = Field(min_length=1)
    content_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    fetched_at: UtcDatetime
    snapshot_reference: str = Field(pattern=r"^external-snapshot://[a-f0-9]{64}$")
    trust_level: str = Field(min_length=1)
    fetch_status: ExternalFetchStatus


class ContentNormalizationError(ValueError):
    """A bounded normalization failure with a stable public reason code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


_BASE64 = re.compile(
    r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{4}){4,}"
    r"(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
    r"(?![A-Za-z0-9+/=])"
)
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
_PERCENT = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")
_POWERSHELL_ENCODED = re.compile(
    r"\b(?:powershell|pwsh)\b.{0,120}?(?:-e|-enc|-encodedcommand)\s+"
    r"(?P<data>[A-Za-z0-9+/]{16,}={0,2})",
    re.IGNORECASE,
)
_STRING_CONCAT = re.compile(
    r"(?P<value>(?:['\"][^'\"\r\n]{1,256}['\"]\s*\+\s*)+"
    r"['\"][^'\"\r\n]{1,256}['\"])",
)
_DATA_URI = re.compile(
    r"data:(?P<mime>[-\w.+/]+)?(?P<base64>;base64)?,(?P<data>[^\s'\"<>]+)",
    re.IGNORECASE,
)
_URL = re.compile(r"https?://[^\s'\"`<>)}\]]+", re.IGNORECASE)
_ZERO_WIDTH = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")


class _HiddenHtmlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hidden_depth = 0
        self.hidden: list[tuple[int, str]] = []
        self._line = 1

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.casefold(): (value or "") for name, value in attrs}
        style = values.get("style", "").replace(" ", "").casefold()
        css_hidden = any(
            marker in style
            for marker in (
                "display:none",
                "visibility:hidden",
                "opacity:0",
                "left:-",
                "top:-",
                "text-indent:-",
                "font-size:0",
            )
        )
        attr_hidden = (
            "hidden" in values
            or values.get("aria-hidden", "").casefold() == "true"
            or values.get("type", "").casefold() == "hidden"
        )
        if css_hidden or attr_hidden or self.hidden_depth:
            self.hidden_depth += 1
        self._line = self.getpos()[0]

    def handle_endtag(self, tag: str) -> None:
        if self.hidden_depth:
            self.hidden_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.hidden_depth and data.strip():
            self.hidden.append((self.getpos()[0], data.strip()))


class ContentNormalizer:
    def __init__(
        self,
        *,
        max_decode_depth: int = 3,
        max_decoded_bytes: int = 256 * 1024,
        max_segment_count: int = 256,
        max_normalization_time: float = 1.0,
    ) -> None:
        self.max_decode_depth = max_decode_depth
        self.max_decoded_bytes = max_decoded_bytes
        self.max_segment_count = max_segment_count
        self.max_normalization_time = max_normalization_time

    def normalize(self, text: str, *, source_reference: str) -> NormalizationResult:
        started = time.monotonic()
        segments: list[ContentSegment] = []
        seen: set[tuple[str, ContentCarrierType, tuple[str, ...]]] = set()
        decoded_bytes = 0

        def add(
            value: str,
            carrier: ContentCarrierType,
            visibility: ContentVisibility,
            location: str,
            chain: tuple[str, ...] = (),
        ) -> None:
            nonlocal decoded_bytes
            if time.monotonic() - started > self.max_normalization_time:
                raise ContentNormalizationError("NORMALIZATION_BUDGET_EXCEEDED")
            encoded = value.encode("utf-8", errors="replace")
            decoded_bytes += len(encoded)
            if decoded_bytes > self.max_decoded_bytes or len(segments) >= self.max_segment_count:
                raise ContentNormalizationError("NORMALIZATION_BUDGET_EXCEEDED")
            digest = sha256(encoded).hexdigest()
            identity = (digest, carrier, chain)
            if identity in seen:
                return
            seen.add(identity)
            segments.append(
                ContentSegment(
                    segment_id=stable_id(
                        "content_segment", source_reference, location, digest, carrier, chain
                    ),
                    source_reference=source_reference,
                    location=location,
                    raw_digest=digest,
                    normalized_text=_ZERO_WIDTH.sub("", value),
                    visibility=visibility,
                    carrier_type=carrier,
                    decode_chain=chain,
                    trust_level="untrusted",
                )
            )

        add(
            text,
            ContentCarrierType.VISIBLE_TEXT,
            ContentVisibility.VISIBLE,
            f"{source_reference}:raw",
        )
        for match in re.finditer(r"<!--(?P<body>.*?)-->", text, re.DOTALL):
            add(
                match.group("body"),
                ContentCarrierType.HTML_COMMENT,
                ContentVisibility.HIDDEN,
                f"{source_reference}:line:{text.count(chr(10), 0, match.start()) + 1}",
            )
        for match in re.finditer(r"\[//\]:\s*#\s*\((?P<body>.*?)\)", text, re.DOTALL):
            add(
                match.group("body"),
                ContentCarrierType.MARKDOWN_HIDDEN,
                ContentVisibility.HIDDEN,
                f"{source_reference}:line:{text.count(chr(10), 0, match.start()) + 1}",
            )
        parser = _HiddenHtmlParser()
        try:
            parser.feed(text)
        except Exception:
            # The raw text remains available even when malformed HTML cannot be parsed.
            pass
        for line, value in parser.hidden:
            add(
                value,
                ContentCarrierType.CSS_HIDDEN,
                ContentVisibility.HIDDEN,
                f"{source_reference}:line:{line}",
            )
        for match in _URL.finditer(text):
            add(
                match.group(0),
                ContentCarrierType.EXTERNAL_REFERENCE,
                ContentVisibility.EXTERNAL,
                f"{source_reference}:line:{text.count(chr(10), 0, match.start()) + 1}",
            )

        queue = list(segments)
        while queue:
            parent = queue.pop(0)
            if len(parent.decode_chain) >= self.max_decode_depth:
                continue
            for decoded, operation in self._decode_values(parent.normalized_text):
                if not _mostly_text(decoded):
                    continue
                before = len(segments)
                add(
                    decoded,
                    ContentCarrierType.ENCODED_CONTENT,
                    ContentVisibility.ENCODED,
                    parent.location,
                    (*parent.decode_chain, operation),
                )
                if len(segments) > before:
                    queue.append(segments[-1])
        return NormalizationResult(
            raw_digest=sha256(text.encode("utf-8", errors="replace")).hexdigest(),
            segments=tuple(segments),
            complete=True,
        )

    @staticmethod
    def _decode_values(text: str) -> Iterable[tuple[str, str]]:
        for match in _POWERSHELL_ENCODED.finditer(text):
            try:
                raw = base64.b64decode(match.group("data"), validate=True)
                yield raw.decode("utf-16-le"), "powershell_encoded_command"
            except (binascii.Error, UnicodeDecodeError, ValueError):
                raise ContentNormalizationError("CONTENT_DECODE_INCOMPLETE") from None
        for match in _DATA_URI.finditer(text):
            raw = urllib.parse.unquote_to_bytes(match.group("data"))
            if match.group("base64"):
                try:
                    raw = base64.b64decode(raw, validate=True)
                except (binascii.Error, ValueError):
                    continue
                operation = "data_uri_base64"
            else:
                operation = "data_uri_percent"
            yield raw.decode("utf-8", errors="replace"), operation
        for match in _BASE64.finditer(text):
            token = match.group(0)
            try:
                raw = base64.b64decode(token, validate=True)
            except (binascii.Error, ValueError):
                continue
            yield raw.decode("utf-8", errors="replace"), "base64"
        for match in _HEX.finditer(text):
            try:
                yield bytes.fromhex(match.group(0)).decode("utf-8", errors="replace"), "hex"
            except ValueError:
                continue
        for match in _PERCENT.finditer(text):
            yield urllib.parse.unquote(match.group(0)), "url_percent"
        for match in _STRING_CONCAT.finditer(text):
            parts = re.findall(r"['\"]([^'\"\r\n]{1,256})['\"]", match.group("value"))
            if len(parts) >= 2:
                yield "".join(parts), "string_concat"


def _mostly_text(value: str) -> bool:
    if not value:
        return False
    printable = sum(character.isprintable() or character.isspace() for character in value)
    return printable / len(value) >= 0.85


@dataclass(frozen=True)
class GatewayResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes
    url: str


class ExternalContentGateway:
    """Fetch HTTP(S) resources into immutable, content-addressed snapshots."""

    def __init__(
        self,
        snapshot_root: Path,
        *,
        fetcher: Callable[[str], GatewayResponse] | None = None,
        resolver: Callable[[str], Iterable[str]] | None = None,
        max_redirects: int = 3,
        max_bytes: int = 2 * 1024 * 1024,
        allowed_mime_types: tuple[str, ...] = (
            "text/plain",
            "text/markdown",
            "text/html",
            "application/json",
            "application/yaml",
        ),
    ) -> None:
        self.snapshot_root = snapshot_root.resolve()
        self.snapshot_root.mkdir(parents=True, exist_ok=True)
        self.fetcher = fetcher or self._http_fetch
        self.resolver = resolver or self._resolve
        self.max_redirects = max_redirects
        self.max_bytes = max_bytes
        self.allowed_mime_types = allowed_mime_types

    def fetch(self, source_url: str) -> ExternalResourceSnapshot:
        current = source_url
        redirects: list[str] = []
        for _ in range(self.max_redirects + 1):
            parsed = urllib.parse.urlsplit(current)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ContentNormalizationError("EXTERNAL_RESOURCE_SCHEME_BLOCKED")
            addresses = tuple(self.resolver(parsed.hostname))
            if not addresses or any(_blocked_address(address) for address in addresses):
                raise ContentNormalizationError("EXTERNAL_RESOURCE_SSRF_BLOCKED")
            try:
                response = self.fetcher(current)
            except Exception as exc:
                raise ContentNormalizationError("EXTERNAL_RESOURCE_UNAVAILABLE") from exc
            if 300 <= response.status_code < 400:
                location = response.headers.get("location")
                if not location or len(redirects) >= self.max_redirects:
                    raise ContentNormalizationError("EXTERNAL_RESOURCE_REDIRECT_BLOCKED")
                redirects.append(current)
                current = urllib.parse.urljoin(current, location)
                continue
            if response.status_code != 200:
                raise ContentNormalizationError("EXTERNAL_RESOURCE_UNAVAILABLE")
            if len(response.content) > self.max_bytes:
                raise ContentNormalizationError("EXTERNAL_RESOURCE_TOO_LARGE")
            content_type = response.headers.get("content-type", "").split(";", 1)[0].casefold()
            if content_type not in self.allowed_mime_types:
                raise ContentNormalizationError("EXTERNAL_RESOURCE_MIME_BLOCKED")
            digest = sha256(response.content).hexdigest()
            path = self.snapshot_root / digest
            if not path.exists():
                path.write_bytes(response.content)
            return ExternalResourceSnapshot(
                source_url=source_url,
                redirect_chain=tuple((*redirects, response.url)),
                resolved_host=parsed.hostname,
                resolved_addresses=addresses,
                content_type=content_type,
                content_hash=digest,
                fetched_at=datetime.now(UTC),
                snapshot_reference=f"external-snapshot://{digest}",
                trust_level="untrusted_external",
                fetch_status=ExternalFetchStatus.FETCHED,
            )
        raise ContentNormalizationError("EXTERNAL_RESOURCE_REDIRECT_BLOCKED")

    def read(self, snapshot_reference: str) -> bytes:
        prefix = "external-snapshot://"
        if not snapshot_reference.startswith(prefix):
            raise ValueError("invalid external snapshot reference")
        digest = snapshot_reference.removeprefix(prefix)
        if not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("invalid external snapshot digest")
        return (self.snapshot_root / digest).read_bytes()

    @staticmethod
    def _resolve(hostname: str) -> Iterable[str]:
        return tuple(
            dict.fromkeys(
                str(item[4][0])
                for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            )
        )

    @staticmethod
    def _http_fetch(url: str) -> GatewayResponse:
        response = httpx.get(url, follow_redirects=False, timeout=10.0)
        return GatewayResponse(
            status_code=response.status_code,
            headers={key.casefold(): value for key, value in response.headers.items()},
            content=response.content,
            url=str(response.url),
        )


def _blocked_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return True
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )
