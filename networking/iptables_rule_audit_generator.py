#!/usr/bin/env python3
"""
Module: iptables_rule_audit_generator.py
Purpose: Audits active iptables and nftables rules for redundancies, overly 
         permissive access (e.g., 0.0.0.0/0 on sensitive ports), and outputs 
         a structured JSON or text report.
Usage:
    python3 iptables_rule_audit_generator.py [--output report.json] [--verbose]
"""

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("FirewallAuditor")

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"}


def check_privileges():
    """Ensure script is running with root privileges required for firewall inspection."""
    if os.geteuid() != 0:
        logger.error("This script must be run with root privileges (sudo).")
        sys.exit(1)


def run_command(cmd: list) -> str:
    """Execute a system command securely with timeouts and error handling."""
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=True,
        )
        return result.stdout
    except FileNotFoundError:
        logger.warning(f"Command not found: {cmd[0]}")
        return ""
    except subprocess.TimeoutExpired:
        logger.error(f"Command timed out: {' '.join(cmd)}")
        return ""
    except subprocess.CalledProcessError as e:
        logger.error(f"Command failed {' '.join(cmd)}: {e.stderr.strip()}")
        return ""


def audit_iptables() -> dict:
    """Parse active iptables rules and check for common security risks and redundancies."""
    audit_results = {"tool": "iptables", "exposed_ports": [], "redundant_rules": [], "raw_summary": {}}

    iptables_path = shutil.which("iptables")
    if not iptables_path:
        logger.info("iptables binary not found, skipping iptables audit.")
        return audit_results

    output = run_command([iptables_path, "-S"])
    if not output:
        return audit_results

    lines = output.splitlines()
    audit_results["raw_summary"]["total_rules"] = len(lines)

    seen_rules = set()
    for line in lines:
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue

        # Check for redundancy
        if cleaned in seen_rules:
            audit_results["redundant_rules"].append(cleaned)
        else:
            seen_rules.add(cleaned)

        # Check for exposed high-risk ports to 0.0.0.0/0
        if "0.0.0.0/0" in cleaned or "-s 0/0" in cleaned:
            for port, service in SENSITIVE_PORTS.items():
                if f"dpt:{port}" in cleaned or f"--dport {port}" in cleaned:
                    if "-j ACCEPT" in cleaned:
                        audit_results["exposed_ports"].append(
                            {"rule": cleaned, "port": port, "service": service, "risk": "CRITICAL"}
                        )

    return audit_results


def audit_nftables() -> dict:
    """Parse active nftables rules and check for security exposures."""
    audit_results = {"tool": "nftables", "exposed_ports": [], "redundant_rules": [], "raw_summary": {}}

    nft_path = shutil.which("nft")
    if not nft_path:
        logger.info("nftables binary not found, skipping nftables audit.")
        return audit_results

    output = run_command([nft_path, "list", "ruleset"])
    if not output:
        return audit_results

    lines = output.splitlines()
    audit_results["raw_summary"]["total_lines"] = len(lines)

    for line in lines:
        cleaned = line.strip()
        if "accept" in cleaned:
            for port, service in SENSITIVE_PORTS.items():
                if f"port {port}" in cleaned or f"{port}" in cleaned:
                    if "*" in cleaned or "ip saddr 0.0.0.0/0" in cleaned or "counter" in cleaned:
                        # Broad check for public exposure in nftables
                        audit_results["exposed_ports"].append(
                            {"rule": cleaned, "port": port, "service": service, "risk": "HIGH"}
                        )

    return audit_results


def generate_report(output_path: Path, audit_data: dict):
    """Write the structured audit findings to disk as JSON or print to console."""
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "hostname": os.uname().nodename,
        "audits": audit_data,
    }

    formatted_json = json.dumps(report, indent=4)

    if output_path:
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(formatted_json)
            logger.info(f"Audit report successfully written to {output_path}")
        except IOError as e:
            logger.error(f"Failed to write report to {output_path}: {e}")
            sys.exit(2)
    else:
        print(formatted_json)


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Audit active iptables and nftables rules for redundancies and exposed ports."
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Path to save the JSON audit report (prints to stdout if omitted).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose logging output.",
    )
    return parser.parse_args()


def main():
    """Main orchestrator function."""
    args = parse_arguments()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    check_privileges()

    logger.info("Starting firewall rule audit...")

    audit_data = {
        "iptables": audit_iptables(),
        "nftables": audit_nftables(),
    }

    generate_report(args.output, audit_data)
    logger.info("Firewall audit completed successfully.")
    sys.exit(0)


if __name__ == "__main__":
    main()
