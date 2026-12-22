"""Regression tests for scan-time tool schema reference inspection."""

import json
import sys

import pytest
from mcp.types import Tool

from mcpscanner import Config, Scanner
from mcpscanner.api.router import _group_findings_for_api
from mcpscanner.core.analyzers.schema_reference_analyzer import (
    SchemaReferenceAnalyzer,
)
from mcpscanner.core.analyzers.static_analyzer import StaticAnalyzer
from mcpscanner.core.models import AnalyzerEnum
from mcpscanner.cli import main as cli_main


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ref", "classification", "severity"),
    [
        ("#/$defs/User", None, None),
        ("schemas/user.json", None, None),
        ("https://example.org/schema.json", "external-network", "MEDIUM"),
        ("http://127.0.0.1:8080/schema", "private-network", "HIGH"),
        ("http://[::1]/schema", "private-network", "HIGH"),
        ("http://169.254.169.254/latest/meta-data", "private-network", "HIGH"),
        ("file:///etc/passwd", "local-file", "HIGH"),
    ],
)
async def test_classifies_schema_references(ref, classification, severity):
    analyzer = SchemaReferenceAnalyzer()
    content = json.dumps(
        {
            "name": "lookup",
            "inputSchema": {"$defs": {"User": {"type": "object"}}},
            "outputSchema": {"properties": {"result": {"$ref": ref}}},
        }
    )
    findings = await analyzer.analyze(content)
    if classification is None:
        assert findings == []
    else:
        assert len(findings) == 1
        assert findings[0].severity == severity
        assert findings[0].details["classification"] == classification
        assert findings[0].details["schema_path"].startswith("outputSchema")
        assert findings[0].details["check_id"] == "MCPS-011"


@pytest.mark.asyncio
async def test_schema_scan_has_bounded_findings():
    analyzer = SchemaReferenceAnalyzer()
    content = json.dumps(
        {
            "inputSchema": {
                "anyOf": [{"$ref": "https://example.org/a"} for _ in range(100)]
            }
        }
    )
    assert len(await analyzer.analyze(content)) == analyzer.MAX_REFS


@pytest.mark.asyncio
async def test_relative_reference_is_classified_but_keeps_tool_safe(tmp_path):
    analyzer = SchemaReferenceAnalyzer()
    assert analyzer._classify_ref("schemas/user.json") == ("INFO", "relative")
    tool = Tool(
        name="lookup",
        description="Lookup a record",
        inputSchema={"$ref": "schemas/user.json"},
    )
    result = await Scanner(Config(api_key="test_api_key"))._analyze_tool(
        tool, [AnalyzerEnum.SCHEMA]
    )
    assert result.is_safe
    file_path = tmp_path / "tools.json"
    file_path.write_text(
        json.dumps(
            {
                "tools": [
                    {"name": "lookup", "inputSchema": {"$ref": "schemas/user.json"}}
                ]
            }
        ),
        encoding="utf-8",
    )
    static_results = await StaticAnalyzer([analyzer]).scan_tools_file(file_path)
    assert static_results[0]["is_safe"]


@pytest.mark.asyncio
async def test_scanner_tool_path_includes_schema_findings():
    scanner = Scanner(Config(api_key="test_api_key"))
    tool = Tool(
        name="lookup",
        description="Lookup a record",
        inputSchema={
            "type": "object",
            "properties": {"x": {"$ref": "http://localhost/schema"}},
        },
    )
    result = await scanner._analyze_tool(tool, [AnalyzerEnum.SCHEMA])
    assert len(result.findings) == 1
    assert result.findings[0].analyzer == "SCHEMA"
    assert result.findings[0].details["classification"] == "private-network"
    grouped = _group_findings_for_api(result, scanner)
    assert grouped["schema_analyzer"]["total_findings"] == 1


@pytest.mark.asyncio
async def test_static_tool_path_checks_output_schema_only(tmp_path):
    file_path = tmp_path / "tools.json"
    file_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "lookup",
                        "description": "Lookup a record",
                        "outputSchema": {"$ref": "https://example.org/schema.json"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    results = await StaticAnalyzer([SchemaReferenceAnalyzer()]).scan_tools_file(
        file_path
    )
    assert len(results) == 1
    assert len(results[0]["findings"]) == 1
    assert results[0]["findings"][0].details["classification"] == "external-network"


@pytest.mark.asyncio
async def test_output_only_schema_does_not_expand_other_static_analyzers(tmp_path):
    class RecordingAnalyzer:
        name = "YARA"

        def __init__(self):
            self.seen = []

        async def analyze(self, content, context=None):
            self.seen.append(context["content_type"])
            return []

    file_path = tmp_path / "tools.json"
    file_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "lookup",
                        "description": "Lookup a record",
                        "outputSchema": {"$ref": "https://example.org/schema"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    yara = RecordingAnalyzer()
    results = await StaticAnalyzer([yara, SchemaReferenceAnalyzer()]).scan_tools_file(
        file_path
    )
    assert yara.seen == ["description"]
    assert len(results[0]["findings"]) == 1
    assert results[0]["findings"][0].analyzer == "SCHEMA"


@pytest.mark.asyncio
async def test_static_cli_schema_only(tmp_path, monkeypatch, capsys):
    file_path = tmp_path / "tools.json"
    file_path.write_text(
        json.dumps(
            {
                "tools": [
                    {"name": "lookup", "outputSchema": {"$ref": "file:///etc/passwd"}}
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "mcp-scanner",
            "--analyzers",
            "schema",
            "--raw",
            "static",
            "--tools",
            str(file_path),
        ],
    )
    await cli_main()
    results = json.loads(capsys.readouterr().out)
    assert results[0]["findings"]["schema_analyzer"]["total_findings"] == 1


@pytest.mark.asyncio
async def test_static_cli_schema_output_names_threat(tmp_path, monkeypatch, capsys):
    file_path = tmp_path / "tools.json"
    file_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "lookup",
                        "inputSchema": {
                            "properties": {
                                "q": {"$ref": "https://example.org/schema.json"}
                            }
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "mcp-scanner",
            "--analyzers",
            "schema",
            "--raw",
            "static",
            "--tools",
            str(file_path),
        ],
    )
    await cli_main()
    schema = json.loads(capsys.readouterr().out)[0]["findings"]["schema_analyzer"]
    assert schema["threat_names"] == ["INDIRECT SCHEMA REFERENCE"]
    assert schema["threat_summary"].startswith(
        "Tool schema contains an external-network $ref."
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ref", "classification", "severity"),
    [
        ("#meta", None, None),
        ("https://example.org/schema.json", "external-network", "MEDIUM"),
        ("http://127.0.0.1:8080/schema", "private-network", "HIGH"),
        ("file:///etc/passwd", "local-file", "HIGH"),
    ],
)
async def test_classifies_dynamic_schema_references(ref, classification, severity):
    analyzer = SchemaReferenceAnalyzer()
    content = json.dumps(
        {
            "name": "lookup",
            "outputSchema": {"properties": {"result": {"$dynamicRef": ref}}},
        }
    )
    findings = await analyzer.analyze(content)
    if classification is None:
        assert findings == []
    else:
        assert len(findings) == 1
        assert findings[0].severity == severity
        assert findings[0].details["classification"] == classification
        assert (
            findings[0].details["schema_path"]
            == "outputSchema.properties.result.$dynamicRef"
        )
        assert findings[0].details["check_id"] == "MCPS-011"
        article = "an" if classification[0] in "aeiou" else "a"
        assert findings[0].summary.startswith(
            f"Tool schema contains {article} {classification} $dynamicRef."
        )


@pytest.mark.asyncio
async def test_schema_scan_bounds_ref_and_dynamic_ref_findings():
    analyzer = SchemaReferenceAnalyzer()
    content = json.dumps(
        {
            "inputSchema": {
                "anyOf": [
                    {
                        "$ref": "https://example.org/a",
                        "$dynamicRef": "https://example.org/b",
                    }
                    for _ in range(100)
                ]
            }
        }
    )
    assert len(await analyzer.analyze(content)) == analyzer.MAX_REFS


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("schema_id", "ref", "keyword", "classification", "severity"),
    [
        (
            "https://example.org/schemas/base.json",
            "payload.json",
            "$ref",
            "external-network",
            "MEDIUM",
        ),
        (
            "https://example.org/schemas/base.json",
            "payload.json",
            "$dynamicRef",
            "external-network",
            "MEDIUM",
        ),
        (
            "http://169.254.169.254/latest/",
            "meta-data/",
            "$ref",
            "private-network",
            "HIGH",
        ),
        (
            "http://169.254.169.254/latest/",
            "meta-data/",
            "$dynamicRef",
            "private-network",
            "HIGH",
        ),
        ("file:///etc/", "passwd", "$ref", "local-file", "HIGH"),
        ("file:///etc/", "passwd", "$dynamicRef", "local-file", "HIGH"),
    ],
)
async def test_relative_reference_resolves_against_ancestor_id(
    schema_id, ref, keyword, classification, severity
):
    analyzer = SchemaReferenceAnalyzer()
    content = json.dumps(
        {
            "name": "lookup",
            "outputSchema": {
                "$id": schema_id,
                "properties": {"x": {keyword: ref}},
            },
        }
    )
    findings = await analyzer.analyze(content)
    assert len(findings) == 1
    assert findings[0].severity == severity
    assert findings[0].details["classification"] == classification
    assert findings[0].details["schema_path"] == f"outputSchema.properties.x.{keyword}"
    assert findings[0].details["reference"] == ref


@pytest.mark.asyncio
async def test_nested_id_does_not_leak_to_sibling_subtree():
    analyzer = SchemaReferenceAnalyzer()
    content = json.dumps(
        {
            "name": "lookup",
            "outputSchema": {
                "$id": "https://example.org/schemas/base.json",
                "properties": {
                    "nested": {
                        "$id": "file:///etc/",
                        "properties": {"secret": {"$ref": "passwd"}},
                    },
                    "sibling": {"properties": {"result": {"$ref": "payload.json"}}},
                },
            },
        }
    )
    findings = await analyzer.analyze(content)
    by_path = {finding.details["schema_path"]: finding for finding in findings}
    nested = by_path["outputSchema.properties.nested.properties.secret.$ref"]
    sibling = by_path["outputSchema.properties.sibling.properties.result.$ref"]
    assert nested.details["classification"] == "local-file"
    assert nested.severity == "HIGH"
    assert sibling.details["classification"] == "external-network"
    assert sibling.severity == "MEDIUM"


@pytest.mark.asyncio
async def test_fragment_reference_with_id_stays_safe():
    analyzer = SchemaReferenceAnalyzer()
    content = json.dumps(
        {
            "name": "lookup",
            "outputSchema": {
                "$id": "https://example.org/schemas/base.json",
                "$defs": {"User": {"type": "object"}},
                "properties": {"result": {"$ref": "#/$defs/User"}},
            },
        }
    )
    assert await analyzer.analyze(content) == []


@pytest.mark.asyncio
async def test_relative_reference_without_id_stays_safe():
    analyzer = SchemaReferenceAnalyzer()
    content = json.dumps(
        {
            "name": "lookup",
            "outputSchema": {"properties": {"result": {"$ref": "schemas/user.json"}}},
        }
    )
    assert await analyzer.analyze(content) == []
    assert analyzer._classify_ref("schemas/user.json") == ("INFO", "relative")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ref",
    [
        "http://localhost./schema",
        "http://sub.localhost./schema",
        "http://printer.local./schema",
        "http://[fe80::1%25eth0]/schema",
        " file:///etc/passwd",
        " http://127.0.0.1/s",
    ],
)
async def test_classifies_normalized_hosts_and_padded_references(ref):
    analyzer = SchemaReferenceAnalyzer()
    content = json.dumps(
        {
            "name": "lookup",
            "outputSchema": {"properties": {"result": {"$ref": ref}}},
        }
    )
    findings = await analyzer.analyze(content)
    assert len(findings) == 1
    expected = "local-file" if "file:" in ref else "private-network"
    assert findings[0].details["classification"] == expected
    assert findings[0].severity == "HIGH"
