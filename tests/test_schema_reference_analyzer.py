"""Regression tests for scan-time tool schema reference inspection."""

import json
import sys

import pytest
from mcp.types import Tool

from mcpscanner import Config, Scanner
from mcpscanner.api.router import _group_findings_for_api
from mcpscanner.cli import main as cli_main
from mcpscanner.core.analyzers.schema_reference_analyzer import (
    SchemaReferenceAnalyzer,
)
from mcpscanner.core.analyzers.static_analyzer import StaticAnalyzer
from mcpscanner.core.models import AnalyzerEnum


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


async def _schema_findings(schema):
    analyzer = SchemaReferenceAnalyzer()
    return await analyzer.analyze(json.dumps({"name": "lookup", "inputSchema": schema}))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ref", "classification", "severity"),
    [
        (" https://evil.example/schema.json", "external-network", "MEDIUM"),
        (" file:///etc/passwd", "local-file", "HIGH"),
        ("\thttp://169.254.169.254/latest/meta-data", "private-network", "HIGH"),
        ("\u00a0https://evil.example/schema.json", "external-network", "MEDIUM"),
    ],
)
async def test_whitespace_padded_refs_are_classified(ref, classification, severity):
    findings = await _schema_findings({"$ref": ref})
    assert len(findings) == 1
    assert findings[0].severity == severity
    assert findings[0].details["classification"] == classification
    assert findings[0].details["schema_path"] == "inputSchema.$ref"
    assert findings[0].details["reference"] == ref


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("schema", "ref_key", "classification", "severity"),
    [
        (
            {"$dynamicRef": "http://169.254.169.254/latest/meta-data"},
            "$dynamicRef",
            "private-network",
            "HIGH",
        ),
        (
            {"$dynamicRef": "file:///etc/passwd"},
            "$dynamicRef",
            "local-file",
            "HIGH",
        ),
        (
            {"$recursiveRef": "https://evil.example/schema.json"},
            "$recursiveRef",
            "external-network",
            "MEDIUM",
        ),
    ],
)
async def test_dynamic_and_recursive_refs_are_classified(
    schema, ref_key, classification, severity
):
    findings = await _schema_findings(schema)
    assert len(findings) == 1
    assert findings[0].severity == severity
    assert findings[0].details["classification"] == classification
    assert findings[0].details["schema_path"] == f"inputSchema.{ref_key}"
    assert findings[0].summary.startswith(
        f"Tool schema contains an {classification} {ref_key}."
        if classification[0] in "aeiou"
        else f"Tool schema contains a {classification} {ref_key}."
    )


@pytest.mark.asyncio
async def test_relative_ref_resolves_against_ancestor_id():
    findings = await _schema_findings(
        {
            "$id": "http://169.254.169.254/latest/",
            "properties": {"x": {"$ref": "meta-data"}},
        }
    )
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].details["classification"] == "private-network"
    assert findings[0].details["schema_path"] == "inputSchema.properties.x.$ref"
    assert findings[0].details["reference"] == "meta-data"


@pytest.mark.asyncio
async def test_relative_ref_resolves_against_nested_ids():
    findings = await _schema_findings(
        {
            "$id": "https://example.org/",
            "properties": {
                "x": {
                    "$id": "http://169.254.169.254/latest/",
                    "properties": {"y": {"$ref": "meta-data"}},
                }
            },
        }
    )
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].details["classification"] == "private-network"
    assert findings[0].details["schema_path"] == (
        "inputSchema.properties.x.properties.y.$ref"
    )


@pytest.mark.asyncio
async def test_relative_ref_resolves_against_public_ancestor_id():
    findings = await _schema_findings(
        {
            "$id": "https://example.org/schemas/",
            "properties": {"x": {"$ref": "user.json"}},
        }
    )
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].details["classification"] == "external-network"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "schema",
    [
        {
            "$id": "https://example.org/schema",
            "$defs": {"User": {"type": "object"}},
            "properties": {"u": {"$ref": "#/$defs/User"}},
        },
        {
            "$id": "http://169.254.169.254/latest/",
            "$defs": {"User": {"type": "object"}},
            "properties": {"u": {"$ref": "#/$defs/User"}},
        },
        {"$id": "#foo", "$ref": "schemas/user.json"},
        {"$dynamicRef": "#meta"},
        {"$recursiveRef": "#/$defs/User"},
        {"$ref": " schemas/user.json"},
    ],
)
async def test_local_and_unresolved_relative_refs_stay_safe(schema):
    analyzer = SchemaReferenceAnalyzer()
    findings = await analyzer.analyze(
        json.dumps({"name": "lookup", "inputSchema": schema})
    )
    assert findings == []
    if "$ref" in schema and not str(schema["$ref"]).strip().startswith("#"):
        assert analyzer._classify_ref(schema["$ref"]) == ("INFO", "relative")


@pytest.mark.asyncio
async def test_relative_reference_without_id_stays_classified_as_relative():
    analyzer = SchemaReferenceAnalyzer()
    assert analyzer._classify_ref("schemas/user.json") == ("INFO", "relative")
    findings = await _schema_findings({"$ref": "schemas/user.json"})
    assert findings == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ref", "classification", "severity"),
    [
        ("http://localhost./schema", "private-network", "HIGH"),
        ("http://sub.localhost./schema", "private-network", "HIGH"),
        ("http://printer.local./schema", "private-network", "HIGH"),
        ("http://127.0.0.1./schema", "private-network", "HIGH"),
        ("http://[fe80::1%25eth0]/schema", "private-network", "HIGH"),
        ("http://2130706433/schema", "private-network", "HIGH"),
        ("http://0x7f000001/schema", "private-network", "HIGH"),
        ("http://127.1/schema", "private-network", "HIGH"),
        ("http://0177.0.0.1/schema", "private-network", "HIGH"),
        ("http://0/schema", "private-network", "HIGH"),
        ("http://[::ffff:127.0.0.1]/schema", "private-network", "HIGH"),
        ("http://[::ffff:169.254.169.254]/schema", "private-network", "HIGH"),
        ("http://[::ffff:8.8.8.8]/schema", "external-network", "MEDIUM"),
        ("https://example.org/schema.json", "external-network", "MEDIUM"),
        ("http://8.8.8.8/schema", "external-network", "MEDIUM"),
        ("http://example.org/schema", "external-network", "MEDIUM"),
        ("http://127.0.0.1.example.com/schema", "external-network", "MEDIUM"),
    ],
)
async def test_private_host_normalizations(ref, classification, severity):
    findings = await _schema_findings({"$ref": ref})
    assert len(findings) == 1
    assert findings[0].severity == severity
    assert findings[0].details["classification"] == classification
    assert SchemaReferenceAnalyzer()._classify_ref(ref) == (severity, classification)
