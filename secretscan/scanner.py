"""Scanner engine - core scanning logic."""

import os
import math
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .patterns import PATTERNS, SecretPattern, Severity


@dataclass
class Finding:
    file: str
    line_number: int
    column: int
    pattern: SecretPattern
    matched_text: str
    line_content: str

    @property
    def severity(self) -> Severity:
        return self.pattern.severity

    @property
    def name(self) -> str:
        return self.pattern.name

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line_number,
            "column": self.column,
            "severity": self.severity.value,
            "type": self.name,
            "description": self.pattern.description,
            "confidence": self.pattern.confidence,
            "match": self.mask(self.matched_text),
        }

    @staticmethod
    def mask(text: str, visible: int = 4) -> str:
        if len(text) <= visible + 4:
            return "*" * len(text)
        return text[:visible] + "*" * (len(text) - visible * 2) + text[-visible:]


DEFAULT_EXCLUDES = {
    "node_modules", ".git", ".svn", ".hg", "__pycache__", ".tox",
    ".eggs", "*.egg-info", ".mypy_cache", ".pytest_cache", ".venv",
    "venv", "env", ".env", "dist", "build", ".next", ".nuxt",
    "target", "vendor", "bundle", "Pods", ".gradle", ".idea",
    "*.min.js", "*.min.css", "*.map", "package-lock.json",
    "yarn.lock", "poetry.lock", "Gemfile.lock",
}


def _shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def _should_exclude(path: str, excludes: set[str]) -> bool:
    parts = Path(path).parts
    for exc in excludes:
        if exc in parts:
            return True
        # Handle glob-style wildcards
        if "*" in exc:
            for part in parts:
                if Path(part).match(exc):
                    return True
    return False


def _load_ignore_file(scan_path: str) -> set[str]:
    """Load .secretscanignore patterns."""
    ignore_path = os.path.join(scan_path, ".secretscanignore")
    patterns: set[str] = set()
    if os.path.isfile(ignore_path):
        with open(ignore_path, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.add(line)
    return patterns


def scan_file(
    filepath: str,
    patterns: list[SecretPattern] | None = None,
    entropy_threshold: float = 4.5,
    ignore_patterns: set[str] | None = None,
) -> list[Finding]:
    """Scan a single file for secrets."""
    if patterns is None:
        patterns = PATTERNS
    if ignore_patterns is None:
        ignore_patterns = set()

    # Check ignore patterns
    for ip in ignore_patterns:
        if re.search(ip, filepath):
            return []

    findings: list[Finding] = []

    try:
        with open(filepath, "r", errors="ignore") as f:
            lines = f.readlines()
    except (OSError, PermissionError):
        return []

    for line_num, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            # Still scan comments for accidentally committed secrets
            pass

        for pat in patterns:
            for match in pat.pattern.finditer(line):
                matched = match.group(0)
                col = match.start() + 1

                # For LOW severity, verify with entropy check
                if pat.severity == Severity.LOW:
                    entropy = _shannon_entropy(matched)
                    if entropy < entropy_threshold:
                        continue

                findings.append(Finding(
                    file=filepath,
                    line_number=line_num,
                    column=col,
                    pattern=pat,
                    matched_text=matched,
                    line_content=line.rstrip(),
                ))

    return findings


def scan_directory(
    scan_path: str,
    exclude: set[str] | None = None,
    entropy_threshold: float = 4.5,
    ignore_patterns: set[str] | None = None,
) -> list[Finding]:
    """Scan a directory recursively for secrets."""
    if exclude is None:
        exclude = DEFAULT_EXCLUDES.copy()
    else:
        exclude = DEFAULT_EXCLUDES | exclude

    if ignore_patterns is None:
        ignore_patterns = _load_ignore_file(scan_path)
    else:
        ignore_patterns = ignore_patterns | _load_ignore_file(scan_path)

    findings: list[Finding] = []

    for root, dirs, files in os.walk(scan_path):
        # Filter excluded directories in-place
        dirs[:] = [d for d in dirs if not _should_exclude(os.path.join(root, d), exclude)]

        for filename in files:
            filepath = os.path.join(root, filename)
            if _should_exclude(filepath, exclude):
                continue
            # Skip binary files
            try:
                with open(filepath, "rb") as f:
                    chunk = f.read(8192)
                    if b"\x00" in chunk:
                        continue
            except (OSError, PermissionError):
                continue

            findings.extend(scan_file(filepath, None, entropy_threshold, ignore_patterns))

    return findings


def scan_diff(scan_path: str, exclude: set[str] | None = None) -> list[Finding]:
    """Scan only staged/uncommitted changes."""
    if exclude is None:
        exclude = DEFAULT_EXCLUDES.copy()
    else:
        exclude = DEFAULT_EXCLUDES | exclude

    findings: list[Finding] = []

    try:
        result = subprocess.run(
            ["git", "diff", "--unified=0", "HEAD"],
            cwd=scan_path,
            capture_output=True,
            text=True,
            timeout=30,
        )
        diff_output = result.stdout
    except (subprocess.SubprocessError, FileNotFoundError):
        # Fallback: try git diff (unstaged)
        try:
            result = subprocess.run(
                ["git", "diff"],
                cwd=scan_path,
                capture_output=True,
                text=True,
                timeout=30,
            )
            diff_output = result.stdout
        except (subprocess.SubprocessError, FileNotFoundError):
            return []

    # Parse diff hunks
    current_file = None
    current_line = 0
    for line in diff_output.split("\n"):
        if line.startswith("+++ b/") or line.startswith("--- a/"):
            if line.startswith("+++ b/"):
                current_file = os.path.join(scan_path, line[6:])
            continue
        if line.startswith("@@"):
            match = re.search(r"\+(\d+)", line)
            if match:
                current_line = int(match.group(1))
            continue
        if line.startswith("+") and not line.startswith("++"):
            content = line[1:]
            for pat in PATTERNS:
                for m in pat.pattern.finditer(content):
                    findings.append(Finding(
                        file=current_file or "unknown",
                        line_number=current_line,
                        column=m.start() + 1,
                        pattern=pat,
                        matched_text=m.group(0),
                        line_content=content,
                    ))
            current_line += 1

    return findings


def scan_git_history(scan_path: str, max_commits: int = 100) -> list[Finding]:
    """Scan git commit history for secrets."""
    findings: list[Finding] = []

    try:
        result = subprocess.run(
            ["git", "log", f"-{max_commits}", "--pretty=format:%H", "--diff-filter=AM"],
            cwd=scan_path,
            capture_output=True,
            text=True,
            timeout=60,
        )
        commits = result.stdout.strip().split("\n")
    except (subprocess.SubprocessError, FileNotFoundError):
        return []

    for commit in commits:
        if not commit.strip():
            continue
        try:
            result = subprocess.run(
                ["git", "diff-tree", "--no-commit-id", "-r", commit],
                cwd=scan_path,
                capture_output=True,
                text=True,
                timeout=10,
            )
            diff = result.stdout
        except subprocess.SubprocessError:
            continue

        for line in diff.split("\n"):
            # Extract file paths from diff-tree output
            parts = line.split("\t")
            if len(parts) >= 2:
                filepath = os.path.join(scan_path, parts[-1].strip())
                if _should_exclude(filepath, DEFAULT_EXCLUDES):
                    continue
                file_findings = scan_file(filepath)
                for f in file_findings:
                    # Annotate with commit
                    f.file = f"{filepath} (commit {commit[:8]})"
                findings.extend(file_findings)

    return findings
