"""
Example 1: Basic Scan

Scan a directory for leaked secrets.
"""

import os
import tempfile

from secretscan.scanner import scan_directory
from secretscan.report import generate_table
from rich.console import Console

console = Console()

# Create a temp directory with sample files
with tempfile.TemporaryDirectory() as tmpdir:
    # Simulate a config file with leaked secrets
    config = """
# Database configuration
DATABASE_URL=postgresql://admin:s3cretP@ss@db.example.com:5432/myapp

# AWS credentials (oops!)
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

# Stripe
stripe_secret = sk_test_FAKE0000000000000000000
"""
    with open(os.path.join(tmpdir, "config.py"), "w") as f:
        f.write(config)

    # Simulate a file with a private key
    keyfile = """
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7
-----END RSA PRIVATE KEY-----
"""
    with open(os.path.join(tmpdir, "id_rsa"), "w") as f:
        f.write(keyfile)

    # Simulate a GitHub token
    github_file = """
GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij
"""
    with open(os.path.join(tmpdir, ".env.local"), "w") as f:
        f.write(github_file)

    # Run the scan
    console.print(f"[bold cyan]Scanning {tmpdir}...[/bold cyan]\n")
    findings = scan_directory(tmpdir)

    # Display results
    generate_table(findings, console)

    print(f"\nFound {len(findings)} potential secrets!")
    for f in findings:
        print(f"  [{f.severity.value}] {f.name} in {f.file}:{f.line_number}")
