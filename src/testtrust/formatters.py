"""Output formatters for terminal (Rich), JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import html
import json
import re
from typing import Any
from urllib.parse import quote

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from testtrust._version import __version__
from testtrust.models import ScanResult, Severity
from testtrust.rules import RULES, RuleSpec

_SEVERITY_STYLE = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
}
_SARIF_LEVEL = {
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[\]P^_X][^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)"
    r"|\x1b."
)
_CTRL_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]"
)


def sanitize_terminal(text: str, *, single_line: bool = False) -> str:
    """Strip ANSI/C1 escape codes, control chars, and BiDi overrides from text."""
    cleaned = _CTRL_BIDI_RE.sub("", _ANSI_RE.sub("", text))
    if single_line:
        return cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return cleaned


def _md_text(text: str) -> str:
    cleaned = sanitize_terminal(text, single_line=True)
    escaped = html.escape(cleaned, quote=False)
    for ch in ("\\", "|", "`", "[", "]", "(", ")", "!"):
        escaped = escaped.replace(ch, f"\\{ch}")
    return escaped


def _md_code(text: str) -> str:
    cleaned = sanitize_terminal(text, single_line=True)
    cleaned = cleaned.replace("\\", "\\\\").replace("|", "\\|")
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", cleaned)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if cleaned.startswith("`") or cleaned.endswith("`") else ""
    return f"{fence}{pad}{cleaned}{pad}{fence}"


def format_json(result: ScanResult) -> str:
    """Render scan result as formatted JSON."""
    payload = result.to_dict()
    payload["version"] = __version__
    return json.dumps(payload, indent=2)


def format_sarif(result: ScanResult) -> str:
    """Render scan result as SARIF 2.1.0 for GitHub Code Scanning."""
    driver_rules: list[dict[str, Any]] = [
        {
            "id": spec.rule_id,
            "name": spec.name,
            "shortDescription": {"text": spec.name},
            "fullDescription": {"text": spec.summary},
            "help": {
                "text": f"Risk: {spec.risk}\n\nRemediation: {spec.remediation}",
                "markdown": f"**Risk:** {spec.risk}\n\n**Remediation:** {spec.remediation}",
            },
            "defaultConfiguration": {"level": _SARIF_LEVEL[spec.default_severity]},
            "properties": {
                "category": spec.category,
                "confidence": spec.default_confidence.value,
                "tags": ["test-integrity", spec.category],
            },
        }
        for spec in RULES
    ]
    sarif_results: list[dict[str, Any]] = []
    for finding in result.findings:
        msg_text = sanitize_terminal(finding.message)
        if finding.evidence:
            ev_clean = "; ".join(sanitize_terminal(e) for e in finding.evidence)
            msg_text = f"{msg_text} Evidence: {ev_clean}"
        uri = quote(finding.file.replace("\\", "/"), safe="/")
        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
                "properties": {
                    "severity": finding.severity.value,
                    "confidence": finding.confidence.value,
                    "title": sanitize_terminal(finding.title),
                    "evidence": [sanitize_terminal(e) for e in finding.evidence],
                    "remediation": sanitize_terminal(finding.remediation),
                },
            }
        )

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TestTrust",
                        "version": __version__,
                        "informationUri": "https://github.com/ravichauhan/testtrust",
                        "rules": driver_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_markdown(result: ScanResult) -> str:
    """Render scan result as a safe Markdown report suitable for PR comments."""
    summary = result.summary
    mode_label = "staged" if result.mode == "staged" else "diff"
    lines = [
        "## TestTrust Report",
        "",
        (
            f"- **Mode:** {_md_code(mode_label)} | "
            f"**Base:** {_md_code(result.base_ref)} ({_md_code(result.resolved_base[:12])})"
        ),
        f"- **Scanned files:** {len(result.scanned_files)}",
        (
            f"- **Findings:** {summary['total']} "
            f"(high: {summary['high']}, medium: {summary['medium']}, low: {summary['low']})"
        ),
        (f"- **Confidence:** {summary['confirmed']} confirmed, {summary['heuristic']} heuristic"),
    ]
    if summary["baselined"]:
        lines.append(f"- **Baselined (suppressed):** {summary['baselined']}")
    lines.append("")

    if not result.findings:
        lines.append("No suspicious test modifications detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Confidence | Rule | Location | Summary | Evidence |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for finding in result.findings:
        location = _md_code(f"{finding.file}:{finding.line}")
        evidence = _md_text("; ".join(finding.evidence)) if finding.evidence else "-"
        lines.append(
            f"| {finding.severity.value.upper()} "
            f"| {finding.confidence.value} "
            f"| {_md_code(finding.rule_id)} "
            f"| {location} "
            f"| {_md_text(finding.message)} "
            f"| {evidence} |"
        )
    lines.extend(
        [
            "",
            "Run `testtrust explain <RULE_ID>` for risk details and remediation guidance.",
        ]
    )
    return "\n".join(lines)


def render_terminal(result: ScanResult, console: Console) -> None:
    """Render scan result to a Rich console without interpreting untrusted markup."""
    summary = result.summary
    header = Text("TestTrust ", style="bold")
    header.append("mode=")
    header.append(sanitize_terminal(result.mode, single_line=True), style="cyan")
    header.append(" | base=")
    header.append(sanitize_terminal(result.base_ref, single_line=True), style="cyan")
    header.append(f" ({sanitize_terminal(result.resolved_base[:12], single_line=True)})")
    header.append(f" | files={len(result.scanned_files)}")
    if summary["baselined"]:
        header.append(f" | baselined={summary['baselined']}", style="dim")
    console.print(header, highlight=False)

    if not result.findings:
        ok = Text("PASS ", style="bold green")
        ok.append("No suspicious test modifications detected.")
        console.print(ok, highlight=False)
        return

    table = Table(show_header=True, header_style="bold", expand=False)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Confidence", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Location")
    table.add_column("Finding")

    for finding in result.findings:
        detail = Text(sanitize_terminal(finding.message))
        if finding.evidence:
            ev_lines = "\n".join(f"  {sanitize_terminal(item)}" for item in finding.evidence)
            detail.append(f"\n{ev_lines}", style="dim")
        if finding.remediation:
            detail.append(f"\n  fix: {sanitize_terminal(finding.remediation)}", style="italic dim")
        table.add_row(
            Text(finding.severity.value.upper(), style=_SEVERITY_STYLE[finding.severity]),
            Text(finding.confidence.value),
            Text(finding.rule_id),
            Text(sanitize_terminal(f"{finding.file}:{finding.line}", single_line=True)),
            detail,
        )

    console.print(table, highlight=False)
    console.print(
        f"Summary: [red]{summary['high']} high[/red], "
        f"[yellow]{summary['medium']} medium[/yellow], "
        f"[cyan]{summary['low']} low[/cyan] "
        f"({summary['confirmed']} confirmed, {summary['heuristic']} heuristic)"
    )


def format_rules_json() -> str:
    """Serialize all detection rules as JSON."""
    return json.dumps([r.to_dict() for r in RULES], indent=2)


def format_rules_markdown() -> str:
    """Render all detection rules as a Markdown table."""
    lines = [
        "| Rule | Severity | Confidence | Category | Name |",
        "| --- | --- | --- | --- | --- |",
    ]
    for spec in RULES:
        lines.append(
            f"| `{spec.rule_id}` | `{spec.default_severity.value}` "
            f"| `{spec.default_confidence.value}` | `{spec.category}` | {_md_text(spec.name)} |"
        )
    return "\n".join(lines)


def render_rules(console: Console) -> None:
    """Render all detection rules to a Rich console."""
    table = Table(title=f"TestTrust Rules ({len(RULES)})", show_header=True, header_style="bold")
    table.add_column("Rule", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Confidence", no_wrap=True)
    table.add_column("Category", no_wrap=True)
    table.add_column("Description")
    for spec in RULES:
        table.add_row(
            Text(spec.rule_id, style="bold"),
            Text(spec.default_severity.value.upper(), style=_SEVERITY_STYLE[spec.default_severity]),
            Text(spec.default_confidence.value),
            Text(spec.category),
            Text(spec.name),
        )
    console.print(table, highlight=False)


def render_rule_detail(spec: RuleSpec, console: Console) -> None:
    """Render a detailed explanation for a single rule."""
    body = Text()
    body.append("Severity: ", style="bold")
    body.append(spec.default_severity.value.upper(), style=_SEVERITY_STYLE[spec.default_severity])
    body.append("   Confidence: ", style="bold")
    body.append(spec.default_confidence.value)
    body.append("   Category: ", style="bold")
    body.append(spec.category)
    body.append("\n\nSummary:\n", style="bold")
    body.append(spec.summary)
    body.append("\n\nRisk:\n", style="bold")
    body.append(spec.risk)
    body.append("\n\nRemediation:\n", style="bold")
    body.append(spec.remediation)
    body.append("\n\nSuspicious example:\n", style="bold red")
    body.append(spec.bad_example)
    body.append("\n\nPreferred example:\n", style="bold green")
    body.append(spec.good_example)
    console.print(
        Panel(body, title=f"{spec.rule_id}: {spec.name}", border_style="cyan"),
        highlight=False,
    )
