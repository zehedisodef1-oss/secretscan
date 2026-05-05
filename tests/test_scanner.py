"""Tests for secretscan."""

import os
import tempfile
import json

from secretscan.scanner import scan_directory, scan_file, _shannon_entropy
from secretscan.report import generate_json, generate_table
from secretscan.patterns import Severity, PATTERNS


def test_entropy():
    """Test Shannon entropy calculation."""
    assert _shannon_entropy("") == 0.0
    assert _shannon_entropy("aaaa") < 1.0
    assert _shannon_entropy("aB3x9K") > 2.0


def test_scan_file_aws_key():
    """Test detection of AWS Access Key."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        f.flush()
        findings = scan_file(f.name)
        os.unlink(f.name)
    
    assert len(findings) >= 1
    assert any("AWS" in fl.name for fl in findings)


def test_scan_file_private_key():
    """Test detection of private keys."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as f:
        f.write("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n")
        f.flush()
        findings = scan_file(f.name)
        os.unlink(f.name)
    
    assert len(findings) >= 1
    assert any(fl.severity == Severity.CRITICAL for fl in findings)


def test_scan_file_github_token():
    """Test detection of GitHub token."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write('GITHUB_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"\n')
        f.flush()
        findings = scan_file(f.name)
        os.unlink(f.name)
    
    assert len(findings) >= 1
    assert any("GitHub" in fl.name for fl in findings)


def test_scan_file_stripe_key():
    """Test detection of Stripe secret key."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write('stripe.api_key = "sk_test_FAKE0000000000000000000678"\n')
        f.flush()
        findings = scan_file(f.name)
        os.unlink(f.name)
    
    assert len(findings) >= 1
    assert any("Stripe" in fl.name for fl in findings)


def test_scan_file_jwt():
    """Test detection of JWT token."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False) as f:
        f.write('const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";\n')
        f.flush()
        findings = scan_file(f.name)
        os.unlink(f.name)
    
    assert len(findings) >= 1
    assert any("JWT" in fl.name for fl in findings)


def test_scan_directory():
    """Test directory scanning."""
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "config.py"), "w") as f:
            f.write('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        with open(os.path.join(tmpdir, "db.py"), "w") as f:
            f.write('DB_URL = "postgresql://admin:pass@db.example.com:5432/mydb"\n')
        
        findings = scan_directory(tmpdir)
        assert len(findings) >= 2


def test_scan_excludes():
    """Test directory exclusion."""
    with tempfile.TemporaryDirectory() as tmpdir:
        os.makedirs(os.path.join(tmpdir, "node_modules"))
        with open(os.path.join(tmpdir, "node_modules", "leak.js"), "w") as f:
            f.write('key = "AKIAIOSFODNN7EXAMPLE"\n')
        with open(os.path.join(tmpdir, "app.py"), "w") as f:
            f.write('key = "AKIAIOSFODNN7EXAMPLE"\n')
        
        findings = scan_directory(tmpdir)
        # Should only find in app.py, not node_modules
        assert all("node_modules" not in f.file for f in findings)


def test_json_report():
    """Test JSON report generation."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        f.flush()
        findings = scan_file(f.name)
        os.unlink(f.name)
    
    json_str = generate_json(findings)
    report = json.loads(json_str)
    
    assert "summary" in report
    assert "findings" in report
    assert len(report["findings"]) >= 1


def test_finding_mask():
    """Test that findings mask sensitive data."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write('KEY = "AKIAIOSFODNN7EXAMPLELONGSTRING"\n')
        f.flush()
        findings = scan_file(f.name)
        os.unlink(f.name)
    
    assert len(findings) >= 1
    masked = findings[0].mask(findings[0].matched_text)
    assert "*" in masked


def test_binary_skip():
    """Test that binary files are skipped in directory scan."""
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "binary.bin"), "wb") as f:
            f.write(b"\x00\x01\x02\x03\x00")
        with open(os.path.join(tmpdir, "text.py"), "w") as f:
            f.write('key = "AKIAIOSFODNN7EXAMPLE"\n')
        
        findings = scan_directory(tmpdir)
        assert all("binary.bin" not in f.file for f in findings)
