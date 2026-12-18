"""Output formatters for terminal (Rich), JSON, and Markdown."""

from __future__ import annotations

import html
import json
import re

from rich.console import Console
from rich.table import Table
from rich.text import Text

from testtrust.models import ScanResult, Severity

_SEVERITY_STYLE = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
}
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b.")
_CTRL_BIDI_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def sanitize_terminal(text: str) -> str:
    """Strip ANSI escape codes, control chars, and BiDi overrides from text."""
    return _CTRL_BIDI_RE.sub("", _ANSI_RE.sub("", text))


def _md_text(text: str) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ")
    escaped = html.escape(cleaned, quote=False)
    return escaped.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`")


def _md_code(text: str) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", cleaned)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if cleaned.startswith("`") or cleaned.endswith("`") else ""
    return f"{fence}{pad}{cleaned}{pad}{fence}"


def format_json(result: ScanResult) -> str:
    """Render scan result as formatted JSON."""
    return json.dumps(result.to_dict(), indent=2)


def format_markdown(result: ScanResult) -> str:
    """Render scan result as a safe Markdown report suitable for PR comments."""
    summary = result.summary
    lines = [
        "## TestTrust Report",
        "",
        f"- **Base:** {_md_code(result.base_ref)} ({_md_code(result.resolved_base[:12])})",
        f"- **Scanned files:** {len(result.scanned_files)}",
        (
            f"- **Findings:** {summary['total']} "
            f"(high: {summary['high']}, medium: {summary['medium']}, low: {summary['low']})"
        ),
        (
            f"- **Confidence:** {summary['confirmed']} confirmed, "
            f"{summary['heuristic']} heuristic"
        ),
        "",
    ]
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
    return "\n".join(lines)


def render_terminal(result: ScanResult, console: Console) -> None:
    """Render scan result to a Rich console without interpreting untrusted markup."""
    summary = result.summary
    header = Text("TestTrust ", style="bold")
    header.append("base=")
    header.append(sanitize_terminal(result.base_ref), style="cyan")
    header.append(f" ({sanitize_terminal(result.resolved_base[:12])})")
    header.append(f" | files={len(result.scanned_files)}")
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
        table.add_row(
            Text(finding.severity.value.upper(), style=_SEVERITY_STYLE[finding.severity]),
            Text(finding.confidence.value),
            Text(finding.rule_id),
            Text(sanitize_terminal(f"{finding.file}:{finding.line}")),
            detail,
        )

    console.print(table, highlight=False)
    console.print(
        f"Summary: [red]{summary['high']} high[/red], "
        f"[yellow]{summary['medium']} medium[/yellow], "
        f"[cyan]{summary['low']} low[/cyan] "
        f"({summary['confirmed']} confirmed, {summary['heuristic']} heuristic)"
    )
