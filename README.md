<div align="center">

# 🔍 secretscan

**Find leaked secrets in your codebase before attackers do**

[![PyPI](https://img.shields.io/pypi/v/secretscan?color=blue)](https://pypi.org/project/secretscan/)
[![Python](https://img.shields.io/pypi/pyversions/secretscan?label=python)](https://pypi.org/project/secretscan/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/zehedisodef1-oss/secretscan/actions/workflows/ci.yml/badge.svg)](https://github.com/zehedisodef1-oss/secretscan/actions/workflows/ci.yml)
[![GitHub stars](https://img.shields.io/github/stars/zehedisodef1-oss/secretscan?style=social)](https://github.com/zehedisodef1-oss/secretscan)

*Lightweight, fast, zero-config secret scanner for Python projects*

[Installation](#installation) • [Quick Start](#quick-start) • [Features](#features) • [Comparison](#comparison)

</div>

---

## Why secretscan?

Every year, thousands of API keys, tokens, and credentials get accidentally pushed to GitHub. **secretscan** catches them before it's too late — lightweight, zero-config, and built for Python developers.

```bash
# One command to scan your entire project
secretscan scan .
```

```
╭─────────────── 🔍 secretscan Report ────────────────╮
│ 5 potential secret(s) found                          │
│  🔴 Critical: 1  |  🟠 High: 2  |  🟡 Medium: 2    │
╰──────────────────────────────────────────────────────╯
┌────┬──────────┬─────────────────────┬──────────────┬──────┬──────────────────┐
│ #  │ Severity │ Type                │ File         │ Line │ Match            │
├────┼──────────┼─────────────────────┼──────────────┼──────┼──────────────────┤
│ 1  │ CRITICAL │ RSA Private Key     │ config/key   │ 1    │ -----BEGIN RSA…  │
│ 2  │ HIGH     │ AWS Access Key ID   │ .env         │ 3    │ AKIA****MPLE     │
│ 3  │ HIGH     │ GitHub Token        │ auth.py      │ 12   │ ghp_****hij      │
│ 4  │ MEDIUM   │ PostgreSQL URL      │ settings.py  │ 5    │ postgres://****  │
│ 5  │ MEDIUM   │ Password in Code    │ db.py        │ 8    │ "sup****234"     │
└────┴──────────┴─────────────────────┴──────────────┴──────┴──────────────────┘
```

## Installation

```bash
pip install secretscan
```

Or install from source:

```bash
git clone https://github.com/zehedisodef1-oss/secretscan.git
cd secretscan
pip install -e .
```

## Quick Start

```bash
# Scan current directory
secretscan scan .

# Scan a specific project
secretscan scan /path/to/project

# Scan only staged/uncommitted changes
secretscan scan . --diff

# Scan git commit history
secretscan scan . --history

# Exclude directories
secretscan scan . --exclude node_modules --exclude vendor

# Filter by severity
secretscan scan . --severity HIGH

# Generate JSON report
secretscan report /path --format json --output report.json

# Generate table report
secretscan report /path --format table

# Manage false positives
secretscan ignore add "test_fixture_.*"
secretscan ignore list
```

## Features

### 🎯 30+ Detection Patterns

| Category | What It Detects |
|----------|----------------|
| **Private Keys** | RSA, SSH, EC, PGP private keys |
| **Cloud API Keys** | AWS (Access Key + Secret), Google API, Heroku |
| **Platform Tokens** | GitHub (PAT, OAuth, Fine-grained), Slack (Bot, User, Webhook) |
| **Payment Keys** | Stripe (Secret + Publishable) |
| **Service Keys** | Twilio, SendGrid, Mailgun |
| **Auth Tokens** | JWT tokens, generic auth tokens |
| **Database URLs** | PostgreSQL, MySQL, MongoDB, Redis connection strings |
| **Passwords** | Hardcoded passwords, credentials in URLs |

### 🔬 Entropy Analysis

Low-confidence matches are validated using **Shannon entropy** analysis. High-entropy strings (random-looking) are more likely to be real secrets.

### 🚦 Severity Classification

| Level | Examples | Exit Code |
|-------|----------|-----------|
| 🔴 **CRITICAL** | Private keys | 1 |
| 🟠 **HIGH** | API keys, tokens | 1 |
| 🟡 **MEDIUM** | Database URLs, passwords | 1 |
| 🔵 **LOW** | Potential secrets (entropy-based) | 1 |

Any finding causes a non-zero exit code — perfect for CI pipelines.

### 📝 .secretscanignore

Exclude false positives with a `.secretscanignore` file:

```
# Ignore test fixtures
test_.*
fixture_

# Ignore specific files
config/examples/.*
```

Or use the CLI:

```bash
secretscan ignore add "test_fixture_.*"
```

### 📊 JSON Reports for CI/CD

```bash
secretscan report . --format json --output secrets-report.json
```

```json
{
  "summary": {"critical": 1, "high": 2, "medium": 1, "low": 0},
  "findings": [
    {
      "file": "config/key.pem",
      "line": 1,
      "severity": "CRITICAL",
      "type": "RSA Private Key",
      "match": "-----BEGI****KEY-----"
    }
  ]
}
```

## Comparison

| Feature | **secretscan** | gitleaks | trivy | detect-secrets |
|---------|:---:|:---:|:---:|:---:|
| Language | Python | Go | Go | Python |
| Zero config | ✅ | ❌ | ❌ | ❌ |
| Binary required | ❌ | ✅ | ✅ | ❌ |
| Entropy analysis | ✅ | ❌ | ❌ | ✅ |
| Git history scan | ✅ | ✅ | ✅ | ❌ |
| Diff-only scan | ✅ | ✅ | ❌ | ❌ |
| Rich CLI output | ✅ | ❌ | ❌ | ❌ |
| Custom patterns | ✅ | ✅ | ✅ | ✅ |
| Ignore file | ✅ | ✅ | ✅ | ✅ |
| JSON output | ✅ | ✅ | ✅ | ✅ |
| Install size | <1MB | ~10MB | ~50MB | <1MB |
| No external deps | ✅ | ❌ | ❌ | ❌ |

**When to use secretscan:** You want a lightweight, Python-native secret scanner that just works — no Go runtime, no complex configs, no heavy dependencies.

## Use in CI/CD

```yaml
# .github/workflows/security.yml
name: Secret Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install secretscan
      - run: secretscan scan .
```

## Programmatic Usage

```python
from secretscan.scanner import scan_directory, scan_file
from secretscan.report import generate_json, generate_table

# Scan a directory
findings = scan_directory("/path/to/project")

# Scan a single file
findings = scan_file("/path/to/config.py")

# Get JSON report
json_report = generate_json(findings)

# Pretty-print to console
from rich.console import Console
generate_table(findings, Console())
```

## Roadmap

- [ ] Custom regex pattern support via config file
- [ ] Pre-commit hook integration
- [ ] SARIF output format
- [ ] GitHub Actions Action (Docker-based)
- [ ] Incremental scanning (cache-based)
- [ ] Team-wide ignore pattern sharing

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

[MIT](LICENSE) © zehedisodef1-oss
