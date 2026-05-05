"""Built-in secret detection patterns."""

import re
from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class SecretPattern:
    name: str
    severity: Severity
    pattern: re.Pattern
    description: str
    confidence: float = 0.9


# Core patterns for secret detection
PATTERNS: list[SecretPattern] = [
    # --- CRITICAL: Private Keys ---
    SecretPattern(
        name="RSA Private Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN RSA PRIVATE KEY-----", re.IGNORECASE),
        description="RSA private key detected",
        confidence=1.0,
    ),
    SecretPattern(
        name="SSH Private Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----", re.IGNORECASE),
        description="OpenSSH private key detected",
        confidence=1.0,
    ),
    SecretPattern(
        name="EC Private Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN EC PRIVATE KEY-----", re.IGNORECASE),
        description="EC private key detected",
        confidence=1.0,
    ),
    SecretPattern(
        name="Generic Private Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN PRIVATE KEY-----", re.IGNORECASE),
        description="Generic private key detected",
        confidence=1.0,
    ),
    SecretPattern(
        name="PGP Private Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----", re.IGNORECASE),
        description="PGP private key block detected",
        confidence=1.0,
    ),

    # --- HIGH: API Keys ---
    SecretPattern(
        name="AWS Access Key ID",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}"),
        description="AWS Access Key ID detected",
        confidence=0.95,
    ),
    SecretPattern(
        name="AWS Secret Access Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?i)aws[_\-\.]?secret[_\-\.]?access[_\-\.]?key[\s]*[=:]\s*[A-Za-z0-9/+=]{40}"),
        description="AWS Secret Access Key detected",
        confidence=0.9,
    ),
    SecretPattern(
        name="GitHub Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"gh[ps]_[A-Za-z0-9_]{36,}"),
        description="GitHub personal access or OAuth token detected",
        confidence=0.95,
    ),
    SecretPattern(
        name="GitHub OAuth Access Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"gho_[A-Za-z0-9]{36}"),
        description="GitHub OAuth token detected",
        confidence=0.95,
    ),
    SecretPattern(
        name="GitHub Fine-Grained PAT",
        severity=Severity.HIGH,
        pattern=re.compile(r"github_pat_[A-Za-z0-9_]{82}"),
        description="GitHub fine-grained PAT detected",
        confidence=0.95,
    ),
    SecretPattern(
        name="Google API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        description="Google API key detected",
        confidence=0.9,
    ),
    SecretPattern(
        name="Google OAuth Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"ya29\.[0-9A-Za-z\-_]+"),
        description="Google OAuth access token detected",
        confidence=0.9,
    ),
    SecretPattern(
        name="Stripe Secret Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
        description="Stripe live secret key detected",
        confidence=0.95,
    ),
    SecretPattern(
        name="Stripe Publishable Key",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"pk_live_[0-9a-zA-Z]{24,}"),
        description="Stripe publishable key detected (less sensitive but worth checking)",
        confidence=0.8,
    ),
    SecretPattern(
        name="Slack Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}"),
        description="Slack bot/user/token detected",
        confidence=0.9,
    ),
    SecretPattern(
        name="Slack Webhook",
        severity=Severity.HIGH,
        pattern=re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
        description="Slack webhook URL detected",
        confidence=0.95,
    ),
    SecretPattern(
        name="Twilio API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"SK[0-9a-fA-F]{32}"),
        description="Twilio API key detected",
        confidence=0.85,
    ),
    SecretPattern(
        name="SendGrid API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}"),
        description="SendGrid API key detected",
        confidence=0.95,
    ),
    SecretPattern(
        name="Mailgun API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"key-[0-9a-zA-Z]{32}"),
        description="Mailgun API key detected",
        confidence=0.9,
    ),
    SecretPattern(
        name="Heroku API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?i)heroku[\s]*[=:]\s*[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
        description="Heroku API key detected",
        confidence=0.85,
    ),

    # --- HIGH: JWT ---
    SecretPattern(
        name="JWT Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),
        description="JSON Web Token detected",
        confidence=0.85,
    ),

    # --- MEDIUM: Database URLs ---
    SecretPattern(
        name="PostgreSQL Connection String",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"postgres(?:ql)?://[^\s'\"]+"),
        description="PostgreSQL connection string detected",
        confidence=0.85,
    ),
    SecretPattern(
        name="MySQL Connection String",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"mysql://[^\s'\"]+"),
        description="MySQL connection string detected",
        confidence=0.85,
    ),
    SecretPattern(
        name="MongoDB Connection String",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"mongodb(?:\+srv)?://[^\s'\"]+"),
        description="MongoDB connection string detected",
        confidence=0.85,
    ),
    SecretPattern(
        name="Redis Connection String",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"rediss?://[^\s'\"]+"),
        description="Redis connection string detected",
        confidence=0.85,
    ),
    SecretPattern(
        name="Generic Database URL",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"(?i)(?:database_url|db_url|db_host|db_connection)[\s]*[=:]\s*[^\s'\"]{10,}"),
        description="Generic database URL variable detected",
        confidence=0.7,
    ),

    # --- MEDIUM: Passwords in code ---
    SecretPattern(
        name="Password in Variable",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"(?i)(?:password|passwd|pwd)\s*[\=:]\s*['\"][^'\"]{4,}['\"]"),
        description="Hardcoded password detected",
        confidence=0.8,
    ),
    SecretPattern(
        name="Password in URL",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"://[^\s:'\"]+:[^\s'\"@]+@[^\s'\"]+"),
        description="Credentials in URL detected (user:pass@host)",
        confidence=0.85,
    ),
    SecretPattern(
        name="Secret in Environment Variable",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"(?i)(?:secret|token|api_key|apikey|access_key|auth_token)[\s]*[\=:]\s*['\"][^'\"]{8,}['\"]"),
        description="Secret value in variable assignment detected",
        confidence=0.7,
    ),

    # --- LOW: Potential secrets ---
    SecretPattern(
        name="Generic High-Entropy String",
        severity=Severity.LOW,
        pattern=re.compile(r"(?i)(?:key|token|secret|auth|credential|password)['\"]?\s*[\=:]\s*['\"][A-Za-z0-9\-_.+/=]{20,}['\"]"),
        description="Potential secret detected (high-entropy string)",
        confidence=0.5,
    ),
    SecretPattern(
        name="Base64 Encoded Secret",
        severity=Severity.LOW,
        pattern=re.compile(r"(?i)(?:secret|key|token|password|credential)[_\-]?(?:base64|encoded|b64)?\s*[\=:]\s*['\"][A-Za-z0-9+/=]{40,}['\"]"),
        description="Base64-encoded potential secret detected",
        confidence=0.5,
    ),
]
