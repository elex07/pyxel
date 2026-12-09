#!/usr/bin/env python3
"""
Module: secret_leak_regex_scanner.py
Purpose: A production-ready pre-commit hook and CI/CD utility to detect hardcoded
         secrets, API keys, tokens, and private keys using high-entropy analysis
         and robust regular expressions.
Usage:
    python3 secret_leak_regex_scanner.py [--staged] [--path <dir_or_file>] [--json]
"""

import argparse
import json
import logging
import math
import os
import re
import sys
import subprocess
from pathlib import Path
from typing import List, Dict, Tuple, Any

# Configure Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("SecretScanner")

# Shannon Entropy Threshold for high-entropy string detection
ENTROPY_THRESHOLD = 4.5
MIN_STRING_LENGTH = 16

# Comprehensive Regex Patterns for Secret Detection
SECRET_PATTERNS = {
    "AWS Access Key ID": r"(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
    "AWS Secret Access Key": r"(?i)(aws_secret_access_key|aws_session_token|secret_key)[\s]*[:=][\s]*['\"`]?([A-Za-z0-9/+=]{40})['\"`]?",
    "Generic API Key": r"(?i)(api[_-]?key|apikey|auth[_-]?token|access[_-]?token)[\s]*[:=][\s]*['\"`]?([a-zA-Z0-9_\-]{16,64})['\"`]?",
    "GitHub Personal Access Token": r"ghp_[a-zA-Z0-9]{36}",
    "GitHub OAuth Access Token": r"gho_[a-zA-Z0-9]{36}",
    "GitHub App Token": r"(ghs|ghr)_[a-zA-Z0-9]{36}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z]{10,48}",
    "Google API Key": r"AIza[0-9A-Za-z-_]{35}",
    "Private Key Block": r"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|ENCRYPTED|PGP)?\s*PRIVATE\s+KEY-----",
    "JWT Token": r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*",
    "Stripe API Key": r"(?i)(sk_live|rk_live|pk_live)_[0-9a-zA-Z]{24,99}",
    "Basic Auth URL": r"https?://[^:\s]+:[^@\s]+@[^\s]+"
}

# Compiled Regex List for Performance
COMPILED_PATTERNS = [(name, re.compile(pattern)) for name, pattern in SECRET_PATTERNS.items()]

# File extensions and paths to ignore
EXCLUDED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".tar", ".gz", 
    ".lock", ".pyc", ".ico", ".woff", ".woff2", ".ttf", ".eot"
}

EXCLUDED_PATHS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"
}


def calculate_shannon_entropy(data: str) -> float:
    """Calculate the Shannon entropy of a string to detect random/encoded secrets."""
    if not data or len(data) < MIN_STRING_LENGTH:
        return 0.0
    
    entropy = 0.0
    length = len(data)
    # Count frequencies of characters
    frequencies = {}
    for char in data:
        frequencies[char] = frequencies.get(char, 0) + 1
        
    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
        
    return entropy


def is_path_excluded(file_path: Path) -> bool:
    """Check if the given file path is in an excluded directory or has an excluded extension."""
    if file_path.suffix.lower() in EXCLUDED_EXTENSIONS:
        return True
    for part in file_path.parts:
        if part in EXCLUDED_PATHS:
            return True
    return False


def get_target_files(staged_only: bool, target_path: str) -> List[Path]:
    """Retrieve the list of files to scan based on git status or filesystem path."""
    files = []
    
    if staged_only:
        try:
            result = subprocess.run(
                ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                capture_output=True,
                text=True,
                check=True
            )
            git_files = result.stdout.strip().splitlines()
            for f in git_files:
                path = Path(f)
                if path.exists() and not is_path_excluded(path):
                    files.append(path.absolute())
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to run git command: {e}")
            sys.exit(2)
        except FileNotFoundError:
            logger.error("Git executable not found. Cannot check staged files.")
            sys.exit(2)
    elif target_path:
        base_path = Path(target_path)
        if base_path.is_file():
            if not is_path_excluded(base_path):
                files.append(base_path.absolute())
        elif base_path.is_dir():
            for p in base_path.rglob("*"):
                if p.is_file() and not is_path_excluded(p):
                    files.append(p.absolute())
    else:
        # Default: scan current working directory
        cwd = Path.cwd()
        for p in cwd.rglob("*"):
            if p.is_file() and not is_path_excluded(p):
                # Ensure we skip hidden git directories explicitly
                if not any(part.startswith('.') for part in p.parts if part != '.'):
                    files.append(p.absolute())
                    
    return files


def scan_file(file_path: Path) -> List[Dict[str, Any]]:
    """Scan a single file for regex matches and high-entropy strings."""
    findings = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except Exception as e:
        logger.debug(f"Skipping file {file_path} due to read error: {e}")
        return findings

    for line_num, line in enumerate(lines, 1):
        stripped_line = line.strip()
        
        # 1. Regex Pattern Matching
        for secret_name, pattern in COMPILED_PATTERNS:
            match = pattern.search(stripped_line)
            if match:
                findings.append({
                    "file": str(file_path),
                    "line": line_num,
                    "type": f"Regex Match: {secret_name}",
                    "snippet": mask_secret(stripped_line)
                })
        
        # 2. Entropy Analysis on tokens/words
        # Tokenize by whitespace and common punctuation delimiters
        tokens = re.split(r'[\s\t,;="\'`<>\[\]{}()]+', stripped_line)
        for token in tokens:
            if len(token) >= MIN_STRING_LENGTH:
                # Exclude tokens that are clearly paths or purely alphabetical/numeric URLs
                if "/" in token and not token.startswith("http"):
                    continue
                entropy = calculate_shannon_entropy(token)
                if entropy >= ENTROPY_THRESHOLD:
                    # Avoid duplicate flagging if already caught by regex
                    if not any(f["line"] == line_num and "Entropy" in f["type"] for f in findings):
                        findings.append({
                            "file": str(file_path),
                            "line": line_num,
                            "type": f"High Entropy String (Score: {entropy:.2f})",
                            "snippet": mask_secret(stripped_line)
                        })
                        
    return findings


def mask_secret(line: str) -> str:
    """Mask potential secrets in output snippets for secure logging."""
    if len(line) > 60:
        return line[:30] + "..." + line[-15:]
    return line


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Pre-commit and CI/CD scanner for hardcoded secrets, API keys, and private keys."
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan only git staged files (ideal for pre-commit hooks)."
    )
    parser.add_argument(
        "--path",
        type=str,
        default="",
        help="Target file or directory path to scan."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output findings in JSON format."
    )
    
    args = parser.parse_args()
    
    logger.info("Initializing secret leak scanner...")
    files_to_scan = get_target_files(args.staged, args.path)
    logger.info(f"Target files identified for scanning: {len(files_to_scan)}")
    
    all_findings: List[Dict[str, Any]] = []
    for file_path in files_to_scan:
        findings = scan_file(file_path)
        all_findings.extend(findings)
        
    if args.json:
        print(json.dumps(all_findings, indent=2))
    else:
        if all_findings:
            logger.error(f"SECURITY ALERT: Found {len(all_findings)} potential secret leak(s)!")
            for finding in all_findings:
                print(
                    f"\n[!] Vulnerability Detected:\n"
                    f"    File:    {finding['file']}\n"
                    f"    Line:    {finding['line']}\n"
                    f"    Type:    {finding['type']}\n"
                    f"    Context: {finding['snippet']}"
                )
        else:
            logger.info("Scan completed successfully. No secrets or high-entropy strings detected.")
            
    # Exit with non-zero status code if secrets are detected to block commits/pipelines
    if all_findings:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
