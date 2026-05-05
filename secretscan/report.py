"""Report generator - JSON and table formats."""

import json
from typing import Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from .scanner import Finding
from .patterns import Severity


SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "dim cyan",
}


def generate_json(findings: list[Finding], output_path: Optional[str] = None) -> str:
    """Generate JSON report."""
    report = {
        "summary": _summary(findings),
        "findings": [f.to_dict() for f in findings],
    }
    json_str = json.dumps(report, indent=2, ensure_ascii=False)
    if output_path:
        with open(output_path, "w") as f:
            f.write(json_str)
    return json_str


def generate_table(findings: list[Finding], console: Optional[Console] = None) -> None:
    """Generate rich table report to console."""
    if console is None:
        console = Console()

    if not findings:
        console.print(Panel("[bold green]✅ No secrets found![/bold green]", title="secretscan"))
        return

    # Summary
    summary = _summary(findings)
    console.print()
    console.print(Panel(
        f"[bold red]{len(findings)}[/bold red] potential secret(s) found\n\n"
        f"  🔴 Critical: {summary['critical']}  |  🟠 High: {summary['high']}  |  "
        f"🟡 Medium: {summary['medium']}  |  🔵 Low: {summary['low']}",
        title="[bold]🔍 secretscan Report[/bold]",
        border_style="red",
    ))

    # Table
    table = Table(show_header=True, header_style="bold", show_lines=True)
    table.add_column("#", style="dim", width=4)
    table.add_column("Severity", width=10)
    table.add_column("Type", width=25)
    table.add_column("File", width=40, no_wrap=True)
    table.add_column("Line", width=5, justify="right")
    table.add_column("Match", width=35)

    for i, finding in enumerate(findings, 1):
        color = SEVERITY_COLORS.get(finding.severity, "white")
        table.add_row(
            str(i),
            f"[{color}]{finding.severity.value}[/{color}]",
            finding.name,
            finding.file,
            str(finding.line_number),
            finding.mask(finding.matched_text),
        )

    console.print(table)
    console.print()


def _summary(findings: list[Finding]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        key = f.severity.value.lower()
        if key in counts:
            counts[key] += 1
    return counts
