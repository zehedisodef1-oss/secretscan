"""CLI interface for secretscan."""

import os
import sys
from pathlib import Path

import click
from rich.console import Console

from .scanner import scan_directory, scan_diff, scan_git_history
from .report import generate_json, generate_table

console = Console()

IGNORE_FILE = ".secretscanignore"


@click.group()
@click.version_option(version="0.1.0", prog_name="secretscan")
def main():
    """🔍 secretscan - Find leaked secrets in your codebase."""
    pass


@main.command()
@click.argument("path", type=click.Path(exists=True))
@click.option("--exclude", "-e", multiple=True, help="Directories/patterns to exclude")
@click.option("--diff", "scan_diff_flag", is_flag=True, help="Scan only staged/uncommitted changes")
@click.option("--history", is_flag=True, help="Scan git commit history")
@click.option("--entropy", default=4.5, type=float, help="Entropy threshold for low-confidence matches")
@click.option("--severity", type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "ALL"]), default="ALL",
              help="Minimum severity level")
def scan(path, exclude, scan_diff_flag, history, entropy, severity):
    """Scan a path for leaked secrets."""
    path = os.path.abspath(path)
    excludes = set(exclude) if exclude else None

    if history:
        console.print("[bold cyan]📂 Scanning git history...[/bold cyan]")
        findings = scan_git_history(path)
    elif scan_diff_flag:
        console.print("[bold cyan]📝 Scanning staged/uncommitted changes...[/bold cyan]")
        findings = scan_diff(path, excludes)
    else:
        console.print(f"[bold cyan]🔍 Scanning {path}...[/bold cyan]")
        findings = scan_directory(path, excludes, entropy)

    # Filter by severity
    if severity != "ALL":
        from .patterns import Severity
        sev = Severity(severity)
        findings = [f for f in findings if f.severity.value >= sev.value or f.severity == sev]
        # Fix: use ordinal comparison
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sev_ord = order[severity]
        findings = [f for f in findings if order[f.severity.value] <= sev_ord]

    generate_table(findings, console)

    if findings:
        sys.exit(1)


@main.command()
@click.argument("path", type=click.Path(exists=True))
@click.option("--format", "fmt", type=click.Choice(["json", "table"]), default="table", help="Output format")
@click.option("--output", "-o", type=click.Path(), help="Output file path")
@click.option("--exclude", "-e", multiple=True, help="Directories/patterns to exclude")
def report(path, fmt, output, exclude):
    """Generate a secrets report."""
    path = os.path.abspath(path)
    excludes = set(exclude) if exclude else None
    findings = scan_directory(path, excludes)

    if fmt == "json":
        result = generate_json(findings, output)
        if not output:
            console.print(result)
        else:
            console.print(f"[green]Report saved to {output}[/green]")
    else:
        generate_table(findings, console)


@main.group()
def ignore():
    """Manage ignore patterns."""
    pass


@ignore.command("add")
@click.argument("pattern")
@click.argument("path", type=click.Path(exists=True), default=".")
def ignore_add(pattern, path):
    """Add a pattern to .secretscanignore."""
    path = os.path.abspath(path)
    ignore_file = os.path.join(path, IGNORE_FILE)

    existing = set()
    if os.path.isfile(ignore_file):
        with open(ignore_file, "r") as f:
            existing = {line.strip() for line in f if line.strip() and not line.startswith("#")}

    if pattern in existing:
        console.print(f"[yellow]Pattern '{pattern}' already in {IGNORE_FILE}[/yellow]")
        return

    with open(ignore_file, "a") as f:
        if not existing:
            f.write("# secretscan ignore patterns\n")
        f.write(f"{pattern}\n")

    console.print(f"[green]✅ Added '{pattern}' to {IGNORE_FILE}[/green]")


@ignore.command("list")
@click.argument("path", type=click.Path(exists=True), default=".")
def ignore_list(path):
    """List current ignore patterns."""
    path = os.path.abspath(path)
    ignore_file = os.path.join(path, IGNORE_FILE)

    if not os.path.isfile(ignore_file):
        console.print(f"[dim]No {IGNORE_FILE} found[/dim]")
        return

    with open(ignore_file, "r") as f:
        content = f.read()
    console.print(f"[bold]{IGNORE_FILE}:[/bold]")
    console.print(content)


if __name__ == "__main__":
    main()
