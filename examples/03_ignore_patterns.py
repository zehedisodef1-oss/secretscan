"""
Example 3: Using ignore patterns and filtering.

Demonstrates .secretscanignore and custom exclude patterns.
"""

import os
import tempfile

from secretscan.scanner import scan_directory
from secretscan.report import generate_table
from rich.console import Console

console = Console()

with tempfile.TemporaryDirectory() as tmpdir:
    # Create files with secrets
    with open(os.path.join(tmpdir, "real_secret.py"), "w") as f:
        f.write('STRIPE_KEY = "sk_test_FAKE0000000000000000000"\n')

    with open(os.path.join(tmpdir, "test_fixture.py"), "w") as f:
        f.write('# Test file with fake key\nFAKE_KEY = "AKIAIOSFODNN7TESTKEY"\n')

    # Create .secretscanignore
    with open(os.path.join(tmpdir, ".secretscanignore"), "w") as f:
        f.write("# Ignore test fixtures\ntest_.*\n")

    # Scan WITHOUT excludes (will find both)
    console.print("[bold]Without ignore file:[/bold]")
    findings_all = scan_directory(tmpdir, ignore_patterns=set())
    generate_table(findings_all, console)

    # Scan WITH .secretscanignore (should skip test_fixture.py)
    console.print("[bold]With .secretscanignore (test files excluded):[/bold]")
    findings_filtered = scan_directory(tmpdir)
    generate_table(findings_filtered, console)

    # Also demonstrate custom excludes
    console.print("[bold]With custom exclude patterns:[/bold]")
    findings_excluded = scan_directory(tmpdir, exclude={"real_secret.py"})
    generate_table(findings_excluded, console)

    print(f"\nWithout ignores: {len(findings_all)} findings")
    print(f"With .secretscanignore: {len(findings_filtered)} findings")
    print(f"With custom exclude: {len(findings_excluded)} findings")
