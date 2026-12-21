# Copyright 2025 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Classify tool schema references without dereferencing them."""

import ipaddress
import json
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urljoin, urlsplit

from .base import BaseAnalyzer, SecurityFinding


class SchemaReferenceAnalyzer(BaseAnalyzer):
    """Inspect advertised input/output schemas for indirect content sources."""

    MAX_NODES = 5000
    MAX_REFS = 32

    def __init__(self) -> None:
        super().__init__("SCHEMA")

    async def analyze(
        self, content: str, context: Optional[Dict[str, Any]] = None
    ) -> List[SecurityFinding]:
        if context and context.get("content_type") == "description":
            return []
        try:
            tool = json.loads(content)
        except (TypeError, ValueError):
            return []
        if not isinstance(tool, dict):
            return []

        findings: List[SecurityFinding] = []
        stack: List[tuple[Any, str, int, Optional[str]]] = [
            (schema, f"{key}", 0, None)
            for key in ("inputSchema", "outputSchema")
            if isinstance((schema := tool.get(key)), (dict, list))
        ]
        nodes = 0
        while stack and nodes < self.MAX_NODES and len(findings) < self.MAX_REFS:
            value, path, depth, base_uri = stack.pop()
            nodes += 1
            if isinstance(value, dict):
                raw_id = value.get("$id")
                if isinstance(raw_id, str) and raw_id.strip():
                    base_uri = self._next_base_uri(base_uri, raw_id)
                for ref_key in ("$ref", "$dynamicRef", "$recursiveRef"):
                    ref = value.get(ref_key)
                    if isinstance(ref, str):
                        classified = self._classify_ref(ref, base_uri)
                        # INFO findings still make ScanResult.is_safe false.
                        # Relative and other informational references are kept
                        # classifiable, but are not security findings by themselves.
                        if classified is not None and classified[0] != "INFO":
                            severity, category = classified
                            article = "an" if category[0] in "aeiou" else "a"
                            findings.append(
                                self.create_security_finding(
                                    severity=severity,
                                    summary=(
                                        f"Tool schema contains {article} {category} "
                                        f"{ref_key}. A client that resolves it may "
                                        "load additional content."
                                    ),
                                    threat_category="Indirect Schema Reference",
                                    details={
                                        "threat_type": "INDIRECT SCHEMA REFERENCE",
                                        "check_id": "MCPS-011",
                                        "classification": category,
                                        "schema_path": f"{path}.{ref_key}",
                                        "reference": ref[:500],
                                        "tool_name": tool.get("name", "unknown"),
                                    },
                                )
                            )
                if depth < 64:
                    stack.extend(
                        (child, f"{path}.{key}", depth + 1, base_uri)
                        for key, child in value.items()
                        if isinstance(child, (dict, list))
                    )
            elif isinstance(value, list) and depth < 64:
                stack.extend(
                    (child, f"{path}[{index}]", depth + 1, base_uri)
                    for index, child in enumerate(value)
                    if isinstance(child, (dict, list))
                )
        return findings

    @staticmethod
    def _next_base_uri(base_uri: Optional[str], raw_id: str) -> Optional[str]:
        """Resolve a schema ``$id`` against the current base URI."""
        raw_id = raw_id.strip()
        # Fragment-only $id values do not establish a retrieval URI.
        if not raw_id or raw_id.startswith("#"):
            return base_uri
        joined = urljoin(base_uri or "", raw_id)
        if not joined or joined.startswith("#"):
            return base_uri
        return joined

    @staticmethod
    def _classify_ref(
        ref: str, base_uri: Optional[str] = None
    ) -> Optional[tuple[str, str]]:
        """Return severity and location class; local fragments need no finding."""
        ref = ref.strip()
        # Keep fragment-only refs local even when an ancestor $id is present.
        if not ref or ref.startswith("#"):
            return None
        try:
            parsed = urlsplit(ref)
            host = parsed.hostname
        except ValueError:
            return "INFO", "malformed"
        if base_uri and not parsed.scheme and not parsed.netloc:
            resolved = urljoin(base_uri, ref)
            if resolved != ref:
                return SchemaReferenceAnalyzer._classify_ref(resolved)
        if parsed.scheme == "file":
            return "HIGH", "local-file"
        if parsed.scheme in ("http", "https") or parsed.netloc:
            if host:
                host = host.lower().rstrip(".")
                if "%" in host:
                    host = host.split("%", 1)[0]
                address = SchemaReferenceAnalyzer._parse_host_address(host)
                if (
                    host == "localhost"
                    or host.endswith(".localhost")
                    or host.endswith(".local")
                    or (address is not None and not address.is_global)
                ):
                    return "HIGH", "private-network"
            return "MEDIUM", "external-network"
        if parsed.scheme:
            return "INFO", "non-HTTP URI"
        return "INFO", "relative"

    @staticmethod
    def _parse_host_address(
        host: str,
    ) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
        """Parse canonical IPs and legacy numeric IPv4 hostnames."""
        address: Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = SchemaReferenceAnalyzer._parse_legacy_ipv4(host)
        if address is None:
            return None
        if (
            isinstance(address, ipaddress.IPv6Address)
            and address.ipv4_mapped is not None
        ):
            return address.ipv4_mapped
        return address

    @staticmethod
    def _parse_legacy_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
        """Parse inet_aton-style IPv4 forms without treating DNS names as IPs."""
        parts = host.split(".")
        if not 1 <= len(parts) <= 4:
            return None
        numbers: List[int] = []
        for part in parts:
            value = SchemaReferenceAnalyzer._parse_ipv4_part(part)
            if value is None:
                return None
            numbers.append(value)
        try:
            if len(numbers) == 1:
                if numbers[0] > 0xFFFFFFFF:
                    return None
                packed = numbers[0]
            elif len(numbers) == 2:
                if numbers[0] > 0xFF or numbers[1] > 0xFFFFFF:
                    return None
                packed = (numbers[0] << 24) | numbers[1]
            elif len(numbers) == 3:
                if numbers[0] > 0xFF or numbers[1] > 0xFF or numbers[2] > 0xFFFF:
                    return None
                packed = (numbers[0] << 24) | (numbers[1] << 16) | numbers[2]
            else:
                if any(number > 0xFF for number in numbers):
                    return None
                packed = (
                    (numbers[0] << 24)
                    | (numbers[1] << 16)
                    | (numbers[2] << 8)
                    | numbers[3]
                )
            return ipaddress.IPv4Address(packed)
        except (ValueError, ipaddress.AddressValueError):
            return None

    @staticmethod
    def _parse_ipv4_part(part: str) -> Optional[int]:
        if not part:
            return None
        if part.startswith("0x"):
            digits = part[2:]
            if not digits or any(char not in "0123456789abcdef" for char in digits):
                return None
            return int(digits, 16)
        if part.startswith("0") and len(part) > 1:
            if any(char not in "01234567" for char in part):
                return None
            return int(part, 8)
        if not part.isdigit():
            return None
        return int(part, 10)
