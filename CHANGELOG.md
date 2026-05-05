# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2025-05-05

### Added
- Initial release of secretscan
- Recursive directory scanning for leaked secrets
- 30+ built-in detection patterns for:
  - Private keys (RSA, SSH, EC, PGP)
  - API keys (AWS, GitHub, Google, Stripe, Slack, Twilio, SendGrid, Mailgun, Heroku)
  - JWT tokens
  - Database connection strings (PostgreSQL, MySQL, MongoDB, Redis)
  - Hardcoded passwords and credentials in URLs
- Entropy-based detection for high-entropy strings
- Severity classification: CRITICAL, HIGH, MEDIUM, LOW
- Rich terminal output with color-coded tables
- JSON report generation for CI/CD integration
- Table report generation
- Git diff scanning (staged/uncommitted changes only)
- Git history scanning (commit history analysis)
- `.secretscanignore` file support for false positive management
- Custom exclude patterns via CLI flags
- CLI with `scan`, `report`, and `ignore` commands
- Shannon entropy analysis for low-confidence matches
