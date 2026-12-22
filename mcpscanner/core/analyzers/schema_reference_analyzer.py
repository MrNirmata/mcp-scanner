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
from typing import Any, Dict, List, Optional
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
                base_uri = self._next_base_uri(base_uri, value)
                for keyword in ("$ref", "$dynamicRef"):
                    if len(findings) >= self.MAX_REFS:
                        break
                    ref = value.get(keyword)
                    if not isinstance(ref, str):
                        continue
                    classified = self._classify_ref(self._effective_ref(ref, base_uri))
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
                                    f"{keyword}. A client that resolves it may "
                                    "load additional content."
                                ),
                                threat_category="Indirect Schema Reference",
                                details={
                                    "threat_type": "INDIRECT SCHEMA REFERENCE",
                                    "check_id": "MCPS-011",
                                    "classification": category,
                                    "schema_path": f"{path}.{keyword}",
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
    def _next_base_uri(base_uri: Optional[str], value: Dict[str, Any]) -> Optional[str]:
        """Apply a schema resource $id to the base URI for this subtree."""
        schema_id = value.get("$id")
        if not isinstance(schema_id, str):
            return base_uri
        schema_id = schema_id.strip()
        if not schema_id or schema_id.startswith("#"):
            return base_uri
        try:
            candidate = urljoin(base_uri, schema_id) if base_uri else schema_id
            parsed = urlsplit(candidate)
        except ValueError:
            return base_uri
        # Adopt absolute bases, and keep composing relative $id values so nested
        # identifiers stay scoped to their own subtree.
        if parsed.scheme or parsed.netloc:
            return candidate
        return candidate or base_uri

    @staticmethod
    def _effective_ref(ref: str, base_uri: Optional[str]) -> str:
        """Resolve a relative reference against an ancestor $id when present."""
        ref = ref.strip()
        if ref.startswith("#") or not base_uri:
            return ref
        try:
            parsed = urlsplit(ref)
            base = urlsplit(base_uri)
        except ValueError:
            return ref
        if parsed.scheme or parsed.netloc:
            return ref
        if not (base.scheme or base.netloc):
            return ref
        return urljoin(base_uri, ref)

    @staticmethod
    def _classify_ref(ref: str) -> Optional[tuple[str, str]]:
        """Return severity and location class; local fragments need no finding."""
        ref = ref.strip()
        if ref.startswith("#"):
            return None
        try:
            parsed = urlsplit(ref)
            host = parsed.hostname
        except ValueError:
            return "INFO", "malformed"
        if parsed.scheme == "file":
            return "HIGH", "local-file"
        if parsed.scheme in ("http", "https") or parsed.netloc:
            if host:
                host = host.rstrip(".").lower()
                if "%" in host:
                    host = host.split("%", 1)[0]
                try:
                    address = ipaddress.ip_address(host)
                except ValueError:
                    address = None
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
